#pragma once

// A vault with two buckets behind in-memory fakes, driven through the shell and its own sync passes: bucket A is AWS-like,
// bucket B Backblaze-like (no conditional PUTs, no storage tiers). For test_vault_buckets.cpp and test_vault_rotation.cpp.

#include "db_suite.hpp"
#include "identities.hpp"
#include "parity.hpp"
#include "versioned_bucket.hpp"

#include "audit/Trail.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/stepup/StepUp.hpp"
#include "concurrency/ThreadPoolManager.hpp"
#include "crypto/secrets/KeyProvider.hpp"
#include "crypto/util/encrypt.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "ops/Error.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/types.hpp"
#include "protocols/ws/handler/Pricing.hpp"
#include "protocols/ws/handler/vault/Keys.hpp"
#include "protocols/ws/handler/vault/Vaults.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/SystemHealth.hpp"
#include "storage/BucketCapability.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Remote.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/ManifestStore.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Event.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteDetach.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>
#include <vl/keykit/kit.hpp>
#include <vl/keykit/seed.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_buckets {

using json = nlohmann::json;
using test_support::versioned::VersionedBucket;
using test_support::versioned::Versioning;
using vault::model::RemoteState;
using vault::remotes::Selector;
using vh::test::parity::tag;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using WsKeys = protocols::ws::handler::VaultKeys;
using WsVaults = protocols::ws::handler::Vaults;

inline Selector named(const std::string& text) { return text; }

class VaultBucketsTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static std::shared_ptr<sync::Controller> previousController;
    inline static std::map<std::string, std::shared_ptr<VersionedBucket>> buckets;
    inline static bool md5Etags = false;   // of the buckets fixture() makes: whether an ETag proves the bytes

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_vault_buckets")) return;
        concurrency::ThreadPoolManager::instance().shutdown();
        concurrency::ThreadPoolManager::instance().init();
        previousController = runtime::Deps::get().syncController;
        runtime::Deps::setSyncController(std::make_shared<sync::Controller>());   // not running: a test runs each pass
        router = test::parity::shellRouter();
        protocols::shell::commands::registerAllCommands(router);
        vault::remote::setControllerFactoryForTesting(
            [](unsigned int, const std::string& bucket) -> std::shared_ptr<storage::s3::Controller> {
                const auto it = buckets.find(bucket);
                return it == buckets.end() ? nullptr : it->second;
            });
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        vault::remote::setControllerFactoryForTesting({});
        buckets.clear();
        runtime::Deps::setSyncController(previousController);
        concurrency::ThreadPoolManager::instance().shutdown();
        tearDownDbSuite();
    }

    // A vault on bucket A, and an empty bucket B it may get.
    struct Fixture {
        uint32_t vault{};
        std::string name;
        std::shared_ptr<VersionedBucket> a, b;
        std::string bucketA, bucketB;
        uint32_t keyB{};

        [[nodiscard]] std::string id() const { return std::to_string(vault); }
        // The manager's engine, which every operation uses, with the fakes behind it: again after each engine swap.
        [[nodiscard]] std::shared_ptr<storage::CloudEngine> engine() const {
            auto e = std::static_pointer_cast<storage::CloudEngine>(runtime::Deps::get().storageManager->getEngine(vault));
            for (const auto& remote : e->remotes())
                remote->setS3ControllerForTesting(remote->row().bucket == bucketB ? b : a);
            e->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
                return std::unique_ptr<storage::RemoteFetchReservation>{};
            });
            e->setDownloadPriceForTesting([](const storage::Remote&) { return std::optional<double>{}; });
            return e;
        }
        [[nodiscard]] vault::model::VaultRemote remote(const std::string& which) const {
            return vault::remotes::resolve(*std::static_pointer_cast<vault::model::S3Vault>(
                                               db::query::vault::Vault::getVault(vault)), named(which));
        }
        [[nodiscard]] json payload() const { return {{"vault_id", vault}, {"api_key_id", keyB}, {"bucket", bucketB}}; }
        [[nodiscard]] std::string addLine(const std::string& more = "") const {
            return "vault remote add " + id() + " --api-key " + std::to_string(keyB) + " --bucket " + bucketB + more;
        }
    };

    static Fixture fixture() {
        const auto v = test_support::versioned::makeCloudVault(superUser, "vb", Versioning::Enabled, true);
        auto key = std::make_shared<vault::model::APIKey>(
            superUser->id, "vb_b2_" + tag(), vault::model::S3Provider::BackblazeB2, "0044testkeyid0000000000",
            "K004secret-value-000000000000000", "us-west-004", "https://s3.us-west-004.backblazeb2.com");
        const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(key);
        Fixture f{.vault = v.id(), .name = v.engine->vault->name, .a = v.bucket, .b = nullptr, .bucketA = v.bucketName,
                  .bucketB = v.bucketName + "-b", .keyB = keyId};
        f.b = std::make_shared<VersionedBucket>(Versioning::Enabled, f.bucketB, key);
        f.b->backblaze();
        f.a->md5Etags = f.b->md5Etags = md5Etags;
        buckets[f.bucketB] = f.b;
        return f;
    }

    // With bucket B in it, named b2 (A is named aws), both holding what the vault has.
    static Fixture withTwo(const std::vector<std::string>& files = {"/a.txt"}, const std::string& tierA = "") {
        const auto f = fixture();
        fillTwo(f, files, tierA);
        return f;
    }
    static void fillTwo(const Fixture& f, const std::vector<std::string>& files, const std::string& tierA) {
        if (!tierA.empty()) {
            EXPECT_EQ(cli("vault remote set " + f.id() + " aws --tier " + tierA).first, 0);
        }
        for (const auto& path : files) write(f, path, "content of " + path);
        (void)pass(f, "aws");
        const auto [code, text] = cli(f.addLine(" --name b2 --yes"));
        EXPECT_EQ(code, 0) << text;
        fill(f);
        forget(f);
    }

    // Ordinary passes until the bucket holds everything; how many.
    static int fill(const Fixture& f) {
        int passes = 0;
        for (; passes < 5 && f.remote("b2").state == RemoteState::Filling; ++passes) (void)pass(f, "b2");
        EXPECT_EQ(f.remote("b2").state, RemoteState::Active) << passes << " passes";
        return passes;
    }

    static void forget(const Fixture& f) {
        for (const auto& bucket : {f.a, f.b}) {
            bucket->clearRequests();
            bucket->resetCounters();
        }
    }

    static std::pair<int, std::string> cli(const std::string& line, const UserPtr& user = superUser) {
        return test::parity::cli(*router, line, user);
    }
    static json cliJson(const std::string& line) {
        const auto [code, out] = cli(line + " --json");
        EXPECT_EQ(code, 0) << out;
        return json::parse(out, nullptr, false);
    }

    static void write(const Fixture& f, const std::string& path, const std::string& text) {
        const auto engine = f.engine();
        (void)fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                          .buffer = std::vector<uint8_t>(text.begin(), text.end()), .engine = engine,
                                          .user = superUser, .overwrite = true});
    }
    static std::shared_ptr<fs::model::File> row(const Fixture& f, const std::string& path) {
        return db::query::fs::File::getFileByPath(f.vault, path);
    }
    static std::string keyOf(const Fixture& f, const std::string& path) { return f.engine()->objectKeyOf(*row(f, path)); }

    static std::shared_ptr<sync::model::Event> pass(const Fixture& f, const std::string& remote, const bool ok = true) {
        const auto engine = f.engine();
        const auto task = std::make_shared<sync::Cloud>(engine, vault::remotes::resolve(*engine, named(remote)));
        (*task)();
        if (ok && task->event) {
            EXPECT_EQ(task->event->status, sync::model::Event::Status::SUCCESS)
                << task->event->error_message << task->event->stall_reason;
        }
        return task->event;
    }

    static uint64_t count(const std::string& sql, const pqxx::params& params) {
        return db::Transactions::exec("test_vault_buckets::count", [&](pqxx::work& txn) {
            return txn.exec(sql, params).one_field_ref().as<uint64_t>();
        });
    }
    // `vh vault remote remove … --confirm`, and the background run it hands over to.
    static vault::remote::detach::RunResult take(const Fixture& f, const std::string& remote, const std::string& more = "") {
        const auto engine = f.engine();
        const auto [code, text] = cli("vault remote remove " + f.id() + " " + remote + " --confirm " + f.name + more);
        EXPECT_EQ(code, 0) << text;
        return code ? vault::remote::detach::RunResult{} : removal(f);
    }
    static vault::remote::detach::RunResult removal(const Fixture& f, const std::function<void(std::string_view)>& step = {}) {
        const auto engine = f.engine();
        auto deps = vault::remote::detach::runtimeRunDeps();
        deps.afterStep = step;
        return vault::remote::detach::run(f.vault, deps);
    }
    static std::string refusal(const Fixture& f, const std::string& remote, const std::string& more = "") {
        const auto [code, text] = cli("vault remote remove " + f.id() + " " + remote + " --confirm " + f.name + more);
        EXPECT_NE(code, 0) << text;
        EXPECT_EQ(rows(f), 2u);
        return text;
    }
    static void evict(const Fixture& f, const std::string& path) {
        ASSERT_TRUE(std::filesystem::remove(row(f, path)->backing_path)) << path;
    }
    static std::string read(const Fixture& f, const std::string& path) {
        const auto reader = f.engine()->openPlaintextReader(row(f, path), {.remote = storage::RemoteFetchPolicy::Hydrate});
        const auto bytes = storage::readAll(*reader, 1 << 20);
        return {bytes.begin(), bytes.end()};
    }
    // Rows that name a remote, in whatever table.
    static uint64_t mentions(const uint32_t remoteId) {
        return db::Transactions::exec("test_vault_buckets::mentions", [&](pqxx::work& txn) {
            uint64_t out = 0;
            for (const auto& r : txn.exec("SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' "
                                          "AND column_name = 'remote_id'"))
                out += txn.exec("SELECT count(*) FROM " + txn.quote_name(r[0].as<std::string>()) + " WHERE remote_id = $1",
                                pqxx::params{remoteId}).one_field_ref().as<uint64_t>();
            return out;
        });
    }
    static std::size_t rows(const Fixture& f) { return db::query::vault::Remote::list(f.vault).size(); }
    static uint64_t audited(const std::string& action, const Fixture& f) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return count("SELECT count(*) FROM audit_event WHERE action = $1 AND vault_id = $2", pqxx::params{action, f.vault});
    }
};

class VaultBucketsRecoveryTest : public VaultBucketsTest {
protected:
    void TearDown() override {
        if (skipTests) return;
        ops::vault_recover::setStoreFactoryForTesting({});
        ops::vault_recover::setEngineHookForTesting({});
        vault::envelopes::setStoreFactoryForTesting({});
        storage::bucket_capability::setControllerFactoryForTesting({});
    }

    // The server is gone: its vault, its disk, its signing keys and its id. The buckets are left.
    static void lose(const uint32_t vaultId) {
        runtime::Deps::get().storageManager->removeVault(vaultId);
        storage::remote_access::clear();
        db::Transactions::exec("test_vault_buckets::lose", [](pqxx::work& txn) {
            for (const auto* t : {"vault_keys", "vault_keys_trashed", "vault_deletion_key"})
                txn.exec(std::string("UPDATE ") + t + " SET attestation_key_id = NULL, attestation = NULL");
            txn.exec("DELETE FROM key_attestation_keys");
            txn.exec("UPDATE device_node SET node_id = gen_random_uuid()::text");
        });
        crypto::secrets::KeyProvider provider(paths::testMode ? "test_key_attest" : "key_attest");
        provider.updateMasterKey(vl::keykit::SecretBytes::random(32).bytes());
        vault::attestation::resetForTesting();
    }

    static json exportOf(const Fixture& f) {
        return ops::vault_keys::toJson(ops::vault_keys::exportVault(superUser, f.vault, ops::vault_keys::Channel::Cli), "admin");
    }

    // The recovery kit `vh-recovery kit add-vault` makes from `vh vault keys status --json` as it is now.
    static json kitOf(const Fixture& f) {
        const auto status = ops::vault_keys::toJson(ops::vault_keys::status(superUser, f.vault).front());
        json entry{{"vault_uid", status.at("vault_uid")},
                   {"origin", {{"node_id", status.at("node_id")}, {"vault_id", f.vault}}},
                   {"attestation_public_keys", status.at("attestation_public_keys")},
                   {"checkpoint", status.at("checkpoint")},
                   {"bucket_checkpoints", status.at("bucket_checkpoints")}};
        return vl::keykit::toJson(vl::keykit::Kit{vl::keykit::RecoverySeed::generate(),
                                                  {vl::keykit::kitVaultFromJson(entry)}});
    }

    // Through `vh vault recover`'s operation, from one bucket.
    static ops::vault_recover::Result recover(const std::string& bucketName, const std::shared_ptr<VersionedBucket>& bucket,
                                              const unsigned int apiKey, const json* exported, const json* kit = nullptr,
                                              ops::vault_recover::Request request = {}) {
        storage::bucket_capability::setControllerFactoryForTesting(
            [bucket](unsigned int, const std::string&) -> std::shared_ptr<storage::s3::Controller> { return bucket; });
        ops::vault_recover::setStoreFactoryForTesting(
            [bucket](unsigned, const std::string&) { return std::make_shared<storage::s3::ManifestStore>(bucket); });
        vault::envelopes::setStoreFactoryForTesting(
            [bucket](vault::model::RemoteRef) { return std::make_shared<storage::s3::ManifestStore>(bucket); });
        ops::vault_recover::setEngineHookForTesting([bucket](const std::shared_ptr<storage::Engine>& engine) {
            const auto cloud = std::static_pointer_cast<storage::CloudEngine>(engine);
            cloud->setS3ControllerForTesting(bucket);
            cloud->setRemoteFetchGate([](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
                return std::unique_ptr<storage::RemoteFetchReservation>{};
            });
        });
        request.api_key_id = apiKey;
        request.bucket = bucketName;
        request.exported = exported;
        request.kit = kit;
        return ops::vault_recover::recover(superUser, request, ops::vault_keys::Channel::Cli);
    }
};

}
