// A vault with buckets at two real providers (design/storage/several-buckets.md), from `vh vault remote add` down:
// Cloudflare R2 or AWS S3, whose manifest is published with conditional writes, and Backblaze B2, whose is a log of versions.
//
// Opt-in (testing.md, "Live provider tests"): the run buckets of tests/helpers/live_bucket.hpp and a database. The vault
// uses its buckets whole, as the product does, so the test empties them when it ends; the run then deletes them. The AWS
// bucket belongs to whoever set VH_AWS_TEST, who deletes it.
//
// Run: (eval "$(grep -E '^export VH_(R2_ADMIN|B2_TEST)_' <repo>/.bashrc)"; VH_LIVE_TESTS=1 bin/tests/run_unit.sh
//       --build-dir <build> -j 1 -- --gtest_filter='LivePair.*')

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/live_bucket.hpp"
#include "../helpers/parity.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/vault/Key.hpp"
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
#include "vault/RemoteDetach.hpp"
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
        if (!live::optedIn() || !live::b2Target().configured()) return;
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
        if (!live::b2Target().configured()) GTEST_SKIP() << "VH_B2_TEST_* are not set";
        Suite::SetUp();
        if (IsSkipped()) return;
        (void)live::takeViolations();
        try {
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
        b2Key = store(live::RunB2Bucket::get().b2().s3Key());
    }

    static unsigned int store(std::shared_ptr<vault::model::APIKey> key) {
        key->user_id = superUser->id;
        return runtime::Deps::get().apiKeyManager->addAPIKey(key);
    }

    // A new vault whose only bucket is `name`'s.
    void createVault(const std::string& name, const std::shared_ptr<vault::model::APIKey>& key, const std::string& bucket) {
        first = name;
        const auto created = ops::vaults::create(superUser, {.name = "live_pair", .type = vault::model::VaultType::S3,
                                                             .s3 = ops::vaults::S3Spec{.api_key_id = store(key), .bucket = bucket}});
        vault = created->id;
        ASSERT_EQ(std::static_pointer_cast<vault::model::S3Vault>(created)->storage_layout,
                  vault::model::StorageLayout::OpaqueV1);
        ASSERT_EQ(stored(first).bucket, bucket);
    }

    // `vh vault remote add`: the estimate, then the bucket, filled by ordinary passes until it is checked and active.
    void addB2() const {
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
    }

    void TearDown() override {
        if (!active) return;
        storage::bucket_capability::setControllerFactoryForTesting({});
        vault::model::setNewEncryptingLayoutForTesting(vault::model::StorageLayout::PathV0);
        if (vault) runtime::Deps::get().storageManager->removeVault(vault);
        try {
            if (first == "r2")
                std::cout << "[live] removed " << live::emptyUnder(live::RunBucket::get().admin(), live::RunBucket::get().key(),
                                                                   live::RunBucket::get().ensure(), "")
                          << " object(s) from R2" << std::endl;
            std::cout << "[live] removed " << live::emptyB2Under(live::RunB2Bucket::get().b2(), b2Bucket, "")
                      << " version(s) from B2" << std::endl;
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

    void evict(const std::string& path) const {
        std::error_code ec;
        std::filesystem::remove(row(path)->backing_path, ec);
    }

    // The file's content, fetched from a bucket: nothing is on disk.
    [[nodiscard]] std::string fetched(const std::string& path) const {
        evict(path);
        const auto bytes = storage::readAll(*engine()->openPlaintextReader(row(path)), 64u << 20);
        return {bytes.begin(), bytes.end()};
    }

    // The same from this bucket alone: the other one is paused.
    [[nodiscard]] std::string readOnlyFrom(const std::string& remote, const std::string& path) const {
        const auto other = remote == "b2" ? first : std::string("b2");
        EXPECT_EQ(cli("vault remote set " + id() + " " + other + " --pause").first, 0);
        std::string text;
        try {
            text = fetched(path);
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

    // 12 MiB: three parts.
    [[nodiscard]] static std::string large() {
        std::string out(12u << 20, '\0');
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<char>((i * 31 + (i >> 11)) & 0xff);
        return out;
    }

    bool active = false;
    std::string first, b2Bucket;   // the name of the vault's first bucket
    unsigned int b2Key{};
    uint32_t vault{};
};

TEST_F(LivePair, AVaultOnR2GetsABackblazeBucketAndEachAloneServesEveryFile) {
    if (!live::target().configured()) GTEST_SKIP() << "VH_R2_ADMIN_* are not set";
    ASSERT_NO_FATAL_FAILURE(createVault("r2", live::apiKey(live::target()), live::RunBucket::get().ensure()));
    const auto content = large();
    write("/small.txt", "small");
    write("/large.bin", content);
    write("/relayed.txt", "only R2 has it when B2 is added");
    ASSERT_NO_FATAL_FAILURE(pass("r2"));
    evict("/relayed.txt");
    ASSERT_NO_FATAL_FAILURE(addB2());

    for (const auto* remote : {"r2", "b2"}) {
        EXPECT_EQ(readOnlyFrom(remote, "/small.txt"), "small") << remote;
        EXPECT_EQ(readOnlyFrom(remote, "/relayed.txt"), "only R2 has it when B2 is added") << remote;
        EXPECT_TRUE(readOnlyFrom(remote, "/large.bin") == content) << remote;
    }

    // Freed from this disk, after both providers' answers proved their copies (/large.bin by the checksum of its parts).
    ASSERT_EQ(cli("vault sync set " + id() + " --sync-strategy cache").first, 0);
    for (const std::string path : {"/small.txt", "/large.bin"}) {
        const auto freed = cli("fs free " + id() + " " + path + " --yes");
        ASSERT_EQ(freed.first, 0) << freed.second;
        std::cout << freed.second << std::flush;
        EXPECT_FALSE(std::filesystem::exists(row(path)->backing_path)) << path;
        EXPECT_TRUE(fetched(path) == (path == "/small.txt" ? "small" : content)) << path;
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

    // A new key: the report first, then each bucket gets every file again. The large one isn't on disk.
    evict("/large.bin");
    const auto report = cli("vault keys rotate " + id());
    ASSERT_EQ(report.first, 0) << report.second;
    std::cout << report.second << std::flush;
    EXPECT_FALSE(db::query::vault::Key::keyRotationInProgress(vault));
    ASSERT_EQ(cli("vault keys rotate " + id() + " --yes").first, 0);
    for (int i = 0; i < 4 && db::query::vault::Key::keyRotationInProgress(vault); ++i)
        for (const auto* remote : {"r2", "b2"}) ASSERT_NO_FATAL_FAILURE(pass(remote));
    ASSERT_FALSE(db::query::vault::Key::keyRotationInProgress(vault));
    EXPECT_EQ(row("/large.bin")->encrypted_with_key_version, 2u);
    for (const auto* remote : {"r2", "b2"}) {
        EXPECT_EQ(readOnlyFrom(remote, "/later.txt"), "written while B2 was paused") << remote;
        EXPECT_TRUE(readOnlyFrom(remote, "/large.bin") == content) << remote;
    }

    // R2 is taken away: it keeps every object, and B2 goes on alone.
    auto& r2 = live::RunBucket::get().admin();
    const auto kept = r2.objectsUnder(live::RunBucket::get().ensure(), "").size();
    const auto removed = cli("vault remote remove " + id() + " r2 --confirm live_pair");
    ASSERT_EQ(removed.first, 0) << removed.second;
    std::cout << removed.second << std::flush;
    const auto run = vault::remote::detach::run(vault, vault::remote::detach::runtimeRunDeps());
    ASSERT_EQ(run.state, vault::remote::detach::State::Done) << run.error.value_or("");
    write("/last.txt", "in B2 alone");
    ASSERT_NO_FATAL_FAILURE(pass("b2"));
    EXPECT_EQ(fetched("/last.txt"), "in B2 alone");
    EXPECT_TRUE(fetched("/large.bin") == content);
    EXPECT_GT(kept, 0u);
    EXPECT_EQ(r2.objectsUnder(live::RunBucket::get().ensure(), "").size(), kept);
}

// AWS archives one directory, by IAM Roles Anywhere without an access key. (AWS bills an archived object for 180 days even
// when it is deleted: a few bytes here.)
TEST_F(LivePair, WhatAwsArchivesIsReadFromBackblazeWithoutARestore) {
    const auto aws = live::awsTarget();
    if (!aws) GTEST_SKIP() << "VH_AWS_TEST is not set";
    ASSERT_NO_FATAL_FAILURE(createVault("aws", aws->s3Key(), aws->bucket));
    const auto content = large();
    ASSERT_EQ(cli("fs mkdir " + id() + " /tapes").first, 0);
    const auto tier = cli("fs tier set " + id() + " /tapes deep_archive");
    ASSERT_EQ(tier.first, 0) << tier.second;
    write("/tapes/small.txt", "a tape");
    write("/large.bin", content);
    ASSERT_NO_FATAL_FAILURE(pass("aws"));

    const auto inAws = [&](const std::string& key) {
        const auto page = engine()->remotes().front()->controller()->listObjectKeysPage("", 1000);
        const auto it = std::ranges::find(page.objects, key, &storage::s3::ObjectVersionInfo::key);
        return it == page.objects.end() ? std::string("absent") : it->storage_class.value_or("STANDARD");
    };
    const auto tape = engine()->objectKeyOf(*row("/tapes/small.txt"));
    EXPECT_EQ(inAws(tape), "DEEP_ARCHIVE");
    EXPECT_EQ(inAws(engine()->objectKeyOf(*row("/large.bin"))), "STANDARD");
    ASSERT_NO_FATAL_FAILURE(addB2());

    EXPECT_TRUE(readOnlyFrom("aws", "/large.bin") == content);
    EXPECT_TRUE(readOnlyFrom("b2", "/large.bin") == content);
    EXPECT_EQ(fetched("/tapes/small.txt"), "a tape") << "AWS can't serve it, B2 can";
    evict("/tapes/small.txt");
    const auto restore = cli("fs restore " + id() + " /tapes/small.txt --yes");
    EXPECT_NE(restore.second.find("no restore needed"), std::string::npos) << restore.second;

    // B2 has it but can't be asked now: that is a wait, not an archive.
    ASSERT_EQ(cli("vault remote set " + id() + " b2 --pause").first, 0);
    try {
        ADD_FAILURE() << "read from an archive: " << fetched("/tapes/small.txt");
    } catch (const storage::ContentArchived& e) {
        ADD_FAILURE() << "called archived while B2 has it: " << e.what();
    } catch (const storage::ContentUnavailable& e) {
        std::cout << "[live] with B2 paused: " << e.what() << std::endl;
    }
    ASSERT_EQ(cli("vault remote set " + id() + " b2 --resume").first, 0);

    ASSERT_EQ(cli("fs rm " + id() + " /tapes/small.txt").first, 0);
    for (int i = 0; i < 2; ++i)
        for (const auto* remote : {"aws", "b2"}) ASSERT_NO_FATAL_FAILURE(pass(remote));
    EXPECT_EQ(inAws(tape), "absent");
    EXPECT_FALSE(inB2(tape));
}

}
