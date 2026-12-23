// A vault with buckets at two real providers (design/storage/several-buckets.md), from `vh vault remote add` down:
// Cloudflare R2, whose manifest is published with conditional writes, and Backblaze B2, whose is a log of versions.
//
// Opt-in (testing.md, "Live provider tests"): the two run buckets of tests/helpers/live_bucket.hpp and a database. The vault
// uses both buckets whole, as the product does, so the test empties them when it ends; the run then deletes them.
//
// Run: (eval "$(grep -E '^export VH_(R2_ADMIN|B2_TEST)_' <repo>/.bashrc)"; VH_LIVE_TESTS=1 bin/tests/run_unit.sh
//       --build-dir <build> -j 1 -- --gtest_filter='LivePair.*')

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/live_bucket.hpp"
#include "../helpers/parity.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Remote.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Event.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_live_pair {

namespace live = test_support::live;
using vault::model::RemoteState;

class LivePair : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static std::shared_ptr<sync::Controller> previousController;

    static void SetUpTestSuite() {
        if (!live::optedIn() || !live::target().configured() || !live::b2Target().configured()) return;
        if (!setUpDbSuite("test_live_pair")) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        concurrency::ThreadPoolManager::instance().init();
        previousController = runtime::Deps::get().syncController;
        runtime::Deps::setSyncController(std::make_shared<sync::Controller>());   // not running: the test runs each pass
        router = test::parity::shellRouter();
        protocols::shell::commands::registerAllCommands(router);
    }
    static void TearDownTestSuite() {
        if (!router) return;
        router.reset();
        runtime::Deps::setSyncController(previousController);
        concurrency::ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    void SetUp() override {
        if (!live::optedIn()) GTEST_SKIP() << "live tests are opt-in: set VH_LIVE_TESTS=1 (and both providers' credentials)";
        if (!live::target().configured() || !live::b2Target().configured())
            GTEST_SKIP() << "the credentials of R2 and of B2 are needed";
        Suite::SetUp();
        if (IsSkipped()) return;
        (void)live::takeViolations();
        try {
            r2Bucket = live::RunBucket::get().ensure();
            b2Bucket = live::RunB2Bucket::get().ensure();
        } catch (const std::exception& e) {
            FAIL() << e.what();
        }
        active = true;
        // As outside tests: a new vault gets the opaque layout, and its bucket is probed.
        vault::model::setNewEncryptingLayoutForTesting(std::nullopt);
        storage::bucket_capability::setControllerFactoryForTesting([](const uint32_t keyId, const std::string& bucket) {
            return vault::remote::controllerFor(0, keyId, bucket);
        });
        const auto store = [](std::shared_ptr<vault::model::APIKey> key) {
            key->user_id = superUser->id;
            return runtime::Deps::get().apiKeyManager->addAPIKey(key);
        };
        r2Key = store(live::apiKey(live::target()));
        b2Key = store(live::RunB2Bucket::get().b2().s3Key());
    }

    void TearDown() override {
        if (!active) return;
        storage::bucket_capability::setControllerFactoryForTesting({});
        vault::model::setNewEncryptingLayoutForTesting(vault::model::StorageLayout::PathV0);
        if (vault) runtime::Deps::get().storageManager->removeVault(vault);
        try {
            const auto r2 = live::emptyUnder(live::RunBucket::get().admin(), live::RunBucket::get().key(), r2Bucket, "");
            const auto b2 = live::emptyB2Under(live::RunB2Bucket::get().b2(), b2Bucket, "");
            std::cout << "[live] removed " << r2 << " object(s) from R2 and " << b2 << " version(s) from B2" << std::endl;
        } catch (const std::exception& e) {
            ADD_FAILURE() << "[live] cleanup failed: " << e.what();
        }
        for (const auto& v : live::takeViolations()) ADD_FAILURE() << "live bucket guard: " << v;
    }

    // The manager's engine, again after each engine swap. Tests have no price catalogue, so no budget is asked.
    [[nodiscard]] std::shared_ptr<storage::CloudEngine> engine() const {
        auto e = std::static_pointer_cast<storage::CloudEngine>(runtime::Deps::get().storageManager->getEngine(vault));
        e->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
            return std::unique_ptr<storage::RemoteFetchReservation>{};
        });
        e->setDownloadPriceForTesting([](const storage::Remote&) { return std::optional<double>{}; });
        return e;
    }
    [[nodiscard]] std::string id() const { return std::to_string(vault); }

    static std::pair<int, std::string> cli(const std::string& line) { return test::parity::cli(*router, line, superUser); }

    void write(const std::string& path, const std::string& text) const {
        const auto e = engine();
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = e->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = e,
                                          .user = superUser, .overwrite = true});
    }
    [[nodiscard]] std::shared_ptr<fs::model::File> row(const std::string& path) const {
        return db::query::fs::File::getFileByPath(vault, path);
    }

    [[nodiscard]] vault::model::VaultRemote stored(const std::string& remote) const {
        const vault::remotes::Selector which{remote};
        return vault::remotes::resolve(
            *std::static_pointer_cast<vault::model::S3Vault>(db::query::vault::Vault::getVault(vault)), which);
    }

    void pass(const std::string& remote) const {
        const auto e = engine();
        const vault::remotes::Selector which{remote};
        const auto task = std::make_shared<sync::Cloud>(e, vault::remotes::resolve(*e, which));
        (*task)();
        ASSERT_TRUE(task->event);
        EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS)
            << remote << ": " << task->event->error_message << task->event->stall_reason;
    }

    // The file's content, fetched from this bucket while the other one is paused, with nothing on disk.
    [[nodiscard]] std::string readOnlyFrom(const std::string& remote, const std::string& path) const {
        const std::string other = remote == "r2" ? "b2" : "r2";
        EXPECT_EQ(cli("vault remote set " + id() + " " + other + " --pause").first, 0);
        std::error_code ec;
        std::filesystem::remove(row(path)->backing_path, ec);
        std::string text;
        try {
            const auto bytes = storage::readAll(*engine()->openPlaintextReader(row(path)), 64u << 20);
            text.assign(bytes.begin(), bytes.end());
        } catch (const std::exception& e) {
            ADD_FAILURE() << path << " from " << remote << ": " << e.what();
        }
        EXPECT_EQ(cli("vault remote set " + id() + " " + other + " --resume").first, 0);
        return text;
    }

    [[nodiscard]] static bool inR2(const std::string& key) {
        return !live::RunBucket::get().admin().objectsUnder(live::RunBucket::get().ensure(), key).empty();
    }
    // As a reader sees it. B2 keeps the versions under a hidden (deleted) file until a lifecycle rule drops them.
    [[nodiscard]] static bool inB2(const std::string& key) {
        const auto versions = live::RunB2Bucket::get().b2().versionsUnder(live::RunB2Bucket::get().ensure(), key);
        return !versions.empty() && versions.front().action == "upload";   // newest first
    }

    bool active = false;
    std::string r2Bucket, b2Bucket;
    unsigned int r2Key{}, b2Key{};
    uint32_t vault{};
};

TEST_F(LivePair, AVaultOnR2GetsABackblazeBucketAndEachAloneServesEveryFile) {
    const auto created = ops::vaults::create(superUser, {.name = "live_pair", .type = vault::model::VaultType::S3,
                                                         .s3 = ops::vaults::S3Spec{.api_key_id = r2Key, .bucket = r2Bucket}});
    vault = created->id;
    ASSERT_EQ(std::static_pointer_cast<vault::model::S3Vault>(created)->storage_layout, vault::model::StorageLayout::OpaqueV1);
    const auto named = cli("vault remote list " + id());
    ASSERT_NE(named.second.find("r2"), std::string::npos) << named.second;

    std::string large(12u << 20, '\0');   // three parts
    for (std::size_t i = 0; i < large.size(); ++i) large[i] = static_cast<char>((i * 31 + (i >> 11)) & 0xff);
    write("/small.txt", "small");
    write("/large.bin", large);
    write("/relayed.txt", "only R2 has it when B2 is added");
    ASSERT_NO_FATAL_FAILURE(pass("r2"));
    std::filesystem::remove(row("/relayed.txt")->backing_path);

    // The estimate, then the bucket, filled by ordinary passes until it is checked and active.
    const auto add = "vault remote add " + id() + " --api-key " + std::to_string(b2Key) + " --bucket " + b2Bucket + " --name b2";
    const auto estimate = cli(add);
    ASSERT_EQ(estimate.first, 0) << estimate.second;
    std::cout << estimate.second << std::flush;
    EXPECT_NE(estimate.second.find("Nothing was changed"), std::string::npos);
    const auto started = cli(add + " --yes");
    ASSERT_EQ(started.first, 0) << started.second;
    for (int i = 0; i < 4 && stored("b2").state == RemoteState::Filling; ++i) ASSERT_NO_FATAL_FAILURE(pass("b2"));
    std::cout << cli("vault remote list " + id()).second << std::flush;
    ASSERT_EQ(stored("b2").state, RemoteState::Active);

    for (const auto* remote : {"r2", "b2"}) {
        EXPECT_EQ(readOnlyFrom(remote, "/small.txt"), "small") << remote;
        EXPECT_EQ(readOnlyFrom(remote, "/relayed.txt"), "only R2 has it when B2 is added") << remote;
        EXPECT_TRUE(readOnlyFrom(remote, "/large.bin") == large) << remote;
    }

    // Written and deleted afterwards: both follow, also what waited while B2 was paused.
    const auto gone = engine()->objectKeyOf(*row("/small.txt"));
    EXPECT_TRUE(inR2(gone));
    EXPECT_TRUE(inB2(gone));
    ASSERT_EQ(cli("vault remote set " + id() + " b2 --pause").first, 0);
    write("/later.txt", "written while B2 was paused");
    ASSERT_EQ(cli("fs rm " + id() + " /small.txt").first, 0);
    for (int i = 0; i < 2; ++i) ASSERT_NO_FATAL_FAILURE(pass("r2"));
    const auto later = engine()->objectKeyOf(*row("/later.txt"));
    EXPECT_TRUE(inR2(later));
    EXPECT_FALSE(inB2(later));
    EXPECT_FALSE(inR2(gone));
    EXPECT_TRUE(inB2(gone));
    ASSERT_EQ(cli("vault remote set " + id() + " b2 --resume").first, 0);
    for (int i = 0; i < 2; ++i) ASSERT_NO_FATAL_FAILURE(pass("b2"));
    EXPECT_TRUE(inB2(later));
    EXPECT_FALSE(inB2(gone));
    EXPECT_EQ(readOnlyFrom("b2", "/later.txt"), "written while B2 was paused");
}

}
