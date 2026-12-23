// The buckets of a vault for operators (design/storage/several-buckets.md §3 to §6): `vh vault remote add | list | set`
// and ws vault.remote.add | .list | .set, how every command names one of several buckets, what pausing one means, and taking
// one away again (`vh vault remote remove`, vault.remote.remove).
// Bucket A is AWS-like, bucket B Backblaze-like (no conditional PUTs, no storage tiers).

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/versioned_bucket.hpp"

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

namespace vh::test_vault_buckets {

using json = nlohmann::json;
using test_support::versioned::VersionedBucket;
using test_support::versioned::Versioning;
using vault::model::RemoteState;
using vault::remotes::Selector;
using vh::test::parity::tag;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using WsKeys = protocols::ws::handler::VaultKeys;
using WsVaults = protocols::ws::handler::Vaults;

// The code an operation refuses with; "" when it doesn't, the message when it is another kind of error.
std::string codeOf(const std::function<void()>& call) {
    try {
        call();
    } catch (const ops::Refused& e) {
        return e.code;
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

Selector named(const std::string& text) { return text; }

// ---- naming a bucket ------------------------------------------------------------------------------------------------

vault::model::S3Vault vaultOf(std::vector<vault::model::VaultRemote> remotes) {
    vault::model::S3Vault v;
    v.id = 9;
    v.remotes = std::move(remotes);
    return v;
}

TEST(VaultRemoteNames, OneIsNeverNamedAndSeveralAlwaysAre) {
    const auto one = vaultOf({{.id = 4, .bucket = "photos", .name = "aws"}});
    EXPECT_EQ(vault::remotes::resolve(one, {}).id, 4u);

    const auto two = vaultOf({{.id = 4, .bucket = "photos", .name = "aws"}, {.id = 5, .bucket = "photos-b2", .name = "b2"}});
    EXPECT_EQ(vault::remotes::resolve(two, named("b2")).id, 5u);
    EXPECT_EQ(vault::remotes::resolve(two, named("4")).id, 4u) << "an id a person typed";
    EXPECT_EQ(vault::remotes::resolve(two, Selector{5u}).id, 5u);
    EXPECT_EQ(vault::remotes::resolve(two, named("photos")).id, 4u) << "the bucket";
    try {
        (void)vault::remotes::resolve(two, {});
        ADD_FAILURE() << "chose one";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "remote_required");
        const std::string text = e.what();
        EXPECT_NE(text.find("aws"), std::string::npos) << text;
        EXPECT_NE(text.find("b2"), std::string::npos) << text;
    }
    for (const auto& unknown : {named("r2"), named("6"), Selector{6u}, named("")}) {
        EXPECT_EQ(codeOf([&] { (void)vault::remotes::resolve(two, unknown); }), "remote_not_found");
        EXPECT_EQ(codeOf([&] { (void)vault::remotes::resolve(one, unknown); }), "remote_not_found") << "never the other one";
    }
    // Two providers may have a bucket of the same name; a name comes before a bucket.
    const auto same = vaultOf({{.id = 4, .bucket = "photos", .name = "aws"}, {.id = 5, .bucket = "photos", .name = "b2"}});
    EXPECT_EQ(codeOf([&] { (void)vault::remotes::resolve(same, named("photos")); }), "remote_required");
    const auto crossed = vaultOf({{.id = 4, .bucket = "b2", .name = "aws"}, {.id = 5, .bucket = "photos", .name = "b2"}});
    EXPECT_EQ(vault::remotes::resolve(crossed, named("b2")).id, 5u);
    EXPECT_THROW((void)vault::remotes::resolve(vaultOf({}), {}), ops::Invalid);
}

// ---- with a database ------------------------------------------------------------------------------------------------

class VaultBucketsTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static std::shared_ptr<sync::Controller> previousController;
    inline static std::map<std::string, std::shared_ptr<VersionedBucket>> buckets;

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
        buckets[f.bucketB] = f.b;
        return f;
    }

    // With bucket B in it, named b2 (A is named aws), both holding what the vault has.
    static Fixture withTwo(const std::vector<std::string>& files = {"/a.txt"}, const std::string& tierA = "") {
        const auto f = fixture();
        if (!tierA.empty()) {
            EXPECT_EQ(cli("vault remote set " + f.id() + " aws --tier " + tierA).first, 0);
        }
        for (const auto& path : files) write(f, path, "content of " + path);
        (void)pass(f, "aws");
        const auto [code, text] = cli(f.addLine(" --name b2 --yes"));
        EXPECT_EQ(code, 0) << text;
        fill(f);
        forget(f);
        return f;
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

// The estimate changes nothing; with --yes the ordinary passes fill the bucket until it is active.
TEST_F(VaultBucketsTest, AddingEstimatesFirstAndThenFillsThroughOrdinaryPasses) {
    const auto f = fixture();
    write(f, "/kept.txt", "on disk");
    write(f, "/evicted.txt", "only in the first bucket");
    (void)pass(f, "aws");
    std::filesystem::remove(row(f, "/evicted.txt")->backing_path);
    forget(f);

    const auto [code, text] = cli(f.addLine());
    EXPECT_EQ(code, 0) << text;
    EXPECT_NE(text.find("Nothing was changed. Add --yes to start."), std::string::npos) << text;
    EXPECT_NE(text.find("download:    1 file(s)"), std::string::npos) << text;
    EXPECT_NE(text.find("from remote aws"), std::string::npos) << text;
    EXPECT_NE(text.find("prefix o/, delete 1 day after hiding"), std::string::npos) << "what B2 keeps is billed: " << text;
    const auto dry = cliJson(f.addLine());
    EXPECT_FALSE(dry.at("started").get<bool>());
    EXPECT_TRUE(dry.at("remote").is_null());
    EXPECT_EQ(dry.at("estimate").at("files"), 2);
    EXPECT_EQ(dry.at("estimate").at("disk_files"), 1);
    ASSERT_EQ(dry.at("estimate").at("fetched").size(), 1u);
    EXPECT_EQ(dry.at("estimate").at("fetched").at(0).at("files"), 1);
    EXPECT_EQ(dry.at("estimate").at("upload").at("files"), 2);
    EXPECT_EQ(rows(f), 1u);
    EXPECT_EQ(f.b->counters().put, 0u) << "only listed";
    EXPECT_TRUE(f.a->requests().empty());
    EXPECT_EQ(audited("vault.remote.add", f), 0u);

    const auto started = cli(f.addLine(" --yes"));
    ASSERT_EQ(started.first, 0) << started.second;
    EXPECT_NE(started.second.find("Added remote 'b2'"), std::string::npos) << started.second;
    EXPECT_EQ(audited("vault.remote.add", f), 1u);
    auto listed = cliJson("vault remote list " + f.id()).at("remotes");
    ASSERT_EQ(listed.size(), 2u);
    EXPECT_EQ(listed.at(0).at("state"), "active");
    EXPECT_EQ(listed.at(0).at("fill").at("pending_files"), 0);
    EXPECT_EQ(listed.at(1).at("name"), "b2");
    EXPECT_EQ(listed.at(1).at("state"), "filling");
    EXPECT_EQ(listed.at(1).at("publish"), "version_log") << "the probe is recorded with it";
    EXPECT_EQ(listed.at(1).at("fill").at("pending_files"), 2);
    const auto shown = cli("vault remote list " + f.id()).second;
    EXPECT_NE(shown.find("filling"), std::string::npos) << shown;
    EXPECT_NE(shown.find("0 of 2"), std::string::npos) << shown;
    EXPECT_NE(shown.find("\nb2: 2 file(s) ("), std::string::npos) << shown;

    fill(f);
    for (const auto* path : {"/kept.txt", "/evicted.txt"}) {
        const auto key = keyOf(f, path);
        ASSERT_TRUE(f.b->current(key)) << path;
        EXPECT_EQ(f.b->current(key)->body, f.a->current(key)->body) << path;
    }
    listed = cliJson("vault remote list " + f.id()).at("remotes");
    EXPECT_EQ(listed.at(1).at("state"), "active");
    EXPECT_TRUE(listed.at(1).at("active_at").is_number());
    EXPECT_NE(cli("vault remote list " + f.id()).second.find("all 2"), std::string::npos);
}

TEST_F(VaultBucketsTest, WhatIsInTheWayIsRefusedBeforeAnythingIsWritten) {
    const auto f = fixture();
    const auto add = [&](const std::function<void(ops::vault_remote::AddRequest&)>& change = {}) {
        ops::vault_remote::AddRequest request{.vault_id = f.vault, .api_key_id = f.keyB, .bucket = f.bucketB, .name = {},
                                              .storage_tier = {}, .start = true};
        if (change) change(request);
        return codeOf([&] { (void)ops::vault_remote::add(superUser, request); });
    };
    const auto a = f.remote("aws");
    EXPECT_EQ(add([&](auto& r) { r.api_key_id = a.api_key_id; r.bucket = a.bucket; }), "bucket_in_use");
    EXPECT_NE(add([](auto& r) { r.bucket = "No_Bucket"; }).find("invalid bucket name"), std::string::npos);
    EXPECT_NE(add([](auto& r) { r.name = "aws"; }).find("already has a remote named"), std::string::npos);
    for (const auto* name : {"", "12", "B2", "-b", "a b"})
        EXPECT_NE(add([&](auto& r) { r.name = name; }).find("name"), std::string::npos) << name;
    EXPECT_NE(add([](auto& r) { r.storage_tier = "no_such_tier"; }), "");

    // A vault's own reason, through the operation (each one: SyncRemotesDb.WhatIsRefusedWithSeveralIsInTheWayOfTheSecond).
    const auto layout = [&](const std::string& to) {
        db::Transactions::exec("test_vault_buckets::layout", [&](pqxx::work& txn) {
            txn.exec("UPDATE s3 SET storage_layout = $2 WHERE vault_id = $1", pqxx::params{f.vault, to});
        });
    };
    layout("path_v0");
    EXPECT_EQ(add(), "layout_not_opaque");
    layout("opaque_v1");
    const auto local = ops::vaults::create(superUser, {.name = "vb_local_" + tag(), .type = vault::model::VaultType::Local});
    EXPECT_EQ(add([&](auto& r) { r.vault_id = local->id; }), "no_remote");

    f.b->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Http503, 200);
    EXPECT_EQ(add(), "bucket_listing_failed");
    f.b->clearFailures();
    (void)f.b->seed("someone/elses.txt", std::string("hello"));
    EXPECT_EQ(add(), "bucket_not_empty");
    EXPECT_EQ(rows(f), 1u);
    EXPECT_EQ(audited("vault.remote.add", f), 0u);
}

TEST_F(VaultBucketsTest, BothSurfacesAskTheSamePermissions) {
    unsigned allowed = 0, refused = 0;
    const auto f = withTwo();
    const auto g = fixture();
    const auto remoteId = f.remote("b2").id;
    for (const auto& role : db::query::rbac::role::Admin::list()) {
        SCOPED_TRACE(role->name);
        auto user = superUser;
        if (role->name != "super_admin") {
            const auto created = test::identities::createUser("vb_" + role->name + tag(), role, tag() + "@vaulthalla.test",
                                                              "x", std::nullopt);
            user = vh::identities::manager().user(created->id);
        }
        const auto session = test::parity::ws(user);
        const auto same = [&](const std::string& what, const std::string& line, const std::function<void()>& ws) {
            const bool viaCli = cli(line, user).first == 0, viaWs = test::parity::succeeds(ws);
            EXPECT_EQ(viaCli, viaWs) << what;
            ++(viaCli ? allowed : refused);
        };
        same("list", "vault remote list " + f.id(), [&] { (void)WsKeys::remoteList(json{{"vault_id", f.vault}}, session); });
        same("add", g.addLine(), [&] { (void)WsKeys::remoteAdd(g.payload(), session); });
        same("set", "vault remote set " + f.id() + " b2 --read-rank 3", [&] {
            (void)WsKeys::remoteSet(json{{"vault_id", f.vault}, {"remote_id", remoteId}, {"read_rank", 3}}, session);
        });
        same("remove", "vault remote remove " + f.id() + " b2", [&] {
            (void)WsKeys::remoteRemove(json{{"vault_id", f.vault}, {"remote_id", remoteId}}, session);
        });
    }
    EXPECT_GE(allowed, 4u);
    EXPECT_GE(refused, 4u);
}

TEST_F(VaultBucketsTest, OnlyStartingAsksForAStepUpAndAgentsNeverChangeBuckets) {
    const auto f = fixture(), g = withTwo();
    const auto session = test::parity::ws(superUser);
    session->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
    session->tokens->refreshToken->jti = "vb-jti-" + tag();
    session->tokens->refreshToken->aal = 1;
    session->tokens->refreshToken->amr = {"pwd"};
    session->tokens->refreshToken->authTime = std::chrono::system_clock::now() - std::chrono::hours(1);
    auto start = f.payload();
    start["start"] = true;
    {
        const auth::stepup::Scope scope(session);
        EXPECT_FALSE(WsKeys::remoteAdd(f.payload(), session).at("started").get<bool>());
        EXPECT_THROW((void)WsKeys::remoteAdd(start, session), ops::StepUpRequired);
        json take{{"vault_id", g.vault}, {"remote_id", g.remote("b2").id}};
        EXPECT_FALSE(WsKeys::remoteRemove(take, session).at("started").get<bool>());
        take["confirm"] = g.name;
        EXPECT_THROW((void)WsKeys::remoteRemove(take, session), ops::StepUpRequired);
    }
    EXPECT_EQ(rows(f), 1u);
    EXPECT_EQ(g.remote("b2").state, RemoteState::Active);
    {
        const protocols::shell::AgentCallScope agent;
        EXPECT_NE(cli(f.addLine()).second.find("not available to agents"), std::string::npos);
        EXPECT_NE(cli("vault remote set " + f.id() + " aws --pause").second.find("not available to agents"), std::string::npos);
        EXPECT_NE(cli("vault remote remove " + g.id() + " b2").second.find("not available to agents"), std::string::npos);
        EXPECT_EQ(cli("vault remote list " + f.id()).first, 0);
    }
    EXPECT_EQ(f.remote("aws").state, RemoteState::Active);
}

// A client that doesn't know a vault may have several buckets.
TEST_F(VaultBucketsTest, AnOldStyleChangeOfTheBucketIsRefusedAndTheRestKeepsWorking) {
    const auto f = withTwo();
    const auto session = test::parity::ws(superUser);
    const auto seen = WsVaults::get(json{{"id", f.vault}}, session).at("vault");
    EXPECT_EQ(seen.at("bucket"), f.bucketA) << "the first one, as before";
    ASSERT_EQ(seen.at("remotes").size(), 2u);
    EXPECT_EQ(seen.at("remotes").at(1).at("name"), "b2");
    EXPECT_EQ(seen.at("remotes").at(1).at("access").at("mode"), "full");

    for (const auto& change : std::vector<json>{{{"bucket", "another-bucket"}}, {{"api_key_id", f.keyB}},
                                                {{"storage_tier_id", "standard_ia"}}}) {
        auto payload = change;
        payload["id"] = f.vault;
        EXPECT_EQ(codeOf([&] { (void)WsVaults::update(payload, session); }), "remote_required") << change;
    }
    EXPECT_EQ(codeOf([&] {
        (void)WsVaults::update(json{{"id", f.vault}, {"bucket", seen.at("bucket")}, {"api_key_id", seen.at("api_key_id")},
                                    {"storage_tier_id", seen.at("storage_tier_id")}, {"description", "both"}}, session);
    }), "") << "nothing about the bucket changes";
    EXPECT_EQ(ops::vaults::get(superUser, f.vault).vault->description, "both");
    EXPECT_EQ(codeOf([&] {
        (void)ops::vaults::update(superUser, {.id = f.vault, .sync = {.strategy = "mirror", .conflict_policy = "keep_remote"}});
    }), "several_remotes_unsupported") << "as vh vault sync set";
    EXPECT_EQ(rows(f), 2u);
}

TEST_F(VaultBucketsTest, EveryCommandAboutOneBucketNamesItOrShowsAll) {
    const auto f = withTwo();
    const auto needs = [&](const std::string& line) {
        const auto [code, out] = cli(line);
        EXPECT_NE(code, 0) << line;
        EXPECT_NE(out.find("has several remotes"), std::string::npos) << line << ": " << out;
        EXPECT_NE(out.find("b2"), std::string::npos) << out;
        const auto wrong = cli(line + " --remote nowhere");
        EXPECT_NE(wrong.second.find("has no remote 'nowhere'"), std::string::npos) << line << ": " << wrong.second;
    };
    needs("vault sync reconcile " + f.id());
    const auto csv = std::filesystem::temp_directory_path() / ("vb_inventory_" + tag() + ".csv");
    std::ofstream(csv) << "bucket,key,size\n";
    needs("vault sync inventory " + f.id() + " --file " + csv.string());
    std::filesystem::remove(csv);
    needs("vault storage probe " + f.id());
    needs("vault remote access " + f.id() + " --set read-only");
    EXPECT_TRUE(f.a->requests().empty() && f.b->requests().empty());
    EXPECT_EQ(codeOf([&] {
        (void)protocols::ws::handler::Pricing::preflight(json{{"vault_id", f.vault}}, test::parity::ws(superUser));
    }), "remote_required");

    const auto reconciled = cli("vault sync reconcile " + f.id() + " --allow-list-scan --remote b2");
    EXPECT_EQ(reconciled.first, 0) << reconciled.second;
    EXPECT_NE(reconciled.second.find("of remote b2"), std::string::npos) << reconciled.second;
    EXPECT_TRUE(f.a->requests().empty());
    EXPECT_FALSE(f.b->requests().empty());

    // Those that show every bucket.
    const auto info = cli("vault sync info " + f.id());
    EXPECT_EQ(info.first, 0) << info.second;
    const auto dry = cli("vault sync dry-run " + f.id() + " --no-pricing");
    EXPECT_EQ(dry.first, 0) << dry.second;
    for (const std::string name : {"aws", "b2"}) {
        EXPECT_NE(info.second.find("Remote " + name + " (bucket "), std::string::npos) << info.second;
        EXPECT_NE(dry.second.find("dry-run of remote " + name), std::string::npos) << dry.second;
    }
    EXPECT_NE(dry.second.find("Upload: 0"), std::string::npos) << dry.second;
    EXPECT_EQ(dry.second.find("Upload: 1"), std::string::npos) << "both hold the file already: " << dry.second;
    const auto one = cli("vault sync dry-run " + f.id() + " --no-pricing --remote b2");
    EXPECT_EQ(one.second.find("of remote aws"), std::string::npos);
    const auto shown = cli("vault info " + f.id()).second;
    EXPECT_NE(shown.find("  b2: bucket " + f.bucketB), std::string::npos) << shown;
    EXPECT_EQ(shown.find("API Key ID: "), std::string::npos) << shown;
    EXPECT_NE(cli("vault list").second.find("s3 (2 buckets)"), std::string::npos);

    EXPECT_EQ(cli("vault remote access " + f.id() + " --set read-only --all").first, 0);
    const auto status = cli("vault remote status " + f.id()).second;
    EXPECT_NE(status.find("remote b2: bucket " + f.bucketB + ", active, access read-only"), std::string::npos) << status;
    EXPECT_EQ(cli("vault remote access " + f.id() + " --set full --remote b2").first, 0);
    const auto access = [&](const std::size_t i) {
        return cliJson("vault remote list " + f.id()).at("remotes").at(i).at("access").at("mode").get<std::string>();
    };
    EXPECT_EQ(access(0), "read_only");
    EXPECT_EQ(access(1), "full");
    EXPECT_EQ(cli("vault remote access " + f.id() + " --set full --all").first, 0);
}

// What a vault with one bucket prints is what it printed before a vault could have several.
TEST_F(VaultBucketsTest, OutputForOneBucketIsAsItWas) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    const auto shown = cli("vault info " + f.id()).second;
    EXPECT_NE(shown.find("API Key ID: " + std::to_string(f.remote("aws").api_key_id) + "\nBucket: " + f.bucketA +
                         "\nStorage Tier: provider default\nStorage Layout: "), std::string::npos) << shown;
    EXPECT_EQ(shown.find("Remotes:"), std::string::npos);
    const auto dry = cli("vault sync dry-run " + f.id() + " --no-pricing").second;
    EXPECT_NE(dry.find("S3 sync dry-run for '" + f.name + "' (ID: " + f.id() + ")"), std::string::npos) << dry;
    EXPECT_NE(dry.find("Upload: 0"), std::string::npos) << dry;
    for (const std::string line : {"vault sync info ", "vault remote status "})
        EXPECT_EQ(cli(line + f.id()).second.find("emote aws"), std::string::npos) << line;
    const auto reconciled = cli("vault sync reconcile " + f.id() + " --allow-list-scan").second;
    EXPECT_NE(reconciled.find("Remote index reconciled for '" + f.name), std::string::npos) << reconciled;
    EXPECT_TRUE(cliJson("vault remote list " + f.id()).at("remotes").at(0).at("fill").is_null());
}

// Storage tiers exist at AWS only (§4): no name is needed there, and none is taken for B2.
TEST_F(VaultBucketsTest, TierCommandsActOnTheBucketThatHasTiers) {
    const auto f = withTwo({"/tapes.mkv"});
    const auto set = cli("fs tier set " + f.id() + " / deep_archive");
    EXPECT_EQ(set.first, 0) << set.second;
    EXPECT_NE(set.second.find("remote aws"), std::string::npos) << set.second;
    EXPECT_NE(cli("fs tier set " + f.id() + " / deep_archive --remote b2").first, 0);
    EXPECT_EQ(cli("fs tier show " + f.id() + " / --remote b2").second.find("deep_archive"), std::string::npos);

    (void)f.engine();
    const auto applied = cli("fs tier apply " + f.id() + " / --yes");
    EXPECT_EQ(applied.first, 0) << applied.second;
    EXPECT_EQ(f.a->current(keyOf(f, "/tapes.mkv"))->storage_class, "DEEP_ARCHIVE");
    EXPECT_NE(f.b->current(keyOf(f, "/tapes.mkv"))->storage_class, "DEEP_ARCHIVE");
}

TEST_F(VaultBucketsTest, ARestoreIsNotAskedForWhileAnotherBucketHasAReadableCopy) {
    const auto f = withTwo({"/tapes.mkv"}, "deep_archive");
    ASSERT_TRUE(f.a->current(keyOf(f, "/tapes.mkv"))->archived());
    std::filesystem::remove(row(f, "/tapes.mkv")->backing_path);
    forget(f);

    const auto plain = cli("fs restore " + f.id() + " /tapes.mkv --yes");
    EXPECT_EQ(plain.first, 0) << plain.second;
    EXPECT_NE(plain.second.find("b2"), std::string::npos) << plain.second;
    EXPECT_NE(plain.second.find("no restore needed"), std::string::npos) << plain.second;
    EXPECT_TRUE(f.a->restores().empty()) << "it can be read from B2";
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
    const auto held = cli("fs restore " + f.id() + " /tapes.mkv");
    EXPECT_NE(held.second.find("can't be read now"), std::string::npos) << held.second;
    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0);

    const auto asked = cli("fs restore " + f.id() + " /tapes.mkv --yes --remote aws");
    EXPECT_EQ(asked.first, 0) << asked.second;
    EXPECT_EQ(f.a->restores().size(), 1u) << asked.second;
}

// Paused: no request, nothing lost, nothing hidden; resuming catches up.
TEST_F(VaultBucketsTest, APausedBucketGetsNoRequestAndCatchesUpWhenItIsResumed) {
    const auto f = withTwo({"/a.txt", "/gone.txt"});
    const auto gone = keyOf(f, "/gone.txt");
    const auto engine = f.engine();
    const auto paused = cli("vault remote set " + f.id() + " b2 --pause");
    ASSERT_EQ(paused.first, 0) << paused.second;
    EXPECT_EQ(audited("vault.remote.set", f), 1u);
    forget(f);

    write(f, "/new.txt", "while paused");
    ASSERT_EQ(cli("fs rm " + f.id() + " /gone.txt").first, 0);
    const auto passes = [&] {
        return count("SELECT count(*) FROM sync_event WHERE remote_id = $1", pqxx::params{f.remote("b2").id});
    };
    const auto before = passes();
    (void)pass(f, "b2", false);
    EXPECT_EQ(passes(), before) << "its pass doesn't run";
    for (int i = 0; i < 2; ++i) (void)pass(f, "aws");   // the trash is emptied once a round
    EXPECT_FALSE(f.a->current(gone));
    EXPECT_TRUE(f.b->current(gone)) << "its delete waits";
    const auto trashed = [&] {
        return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL", pqxx::params{f.vault});
    };
    EXPECT_EQ(trashed(), 1u) << "not finished while a bucket still has it";
    for (const auto& line : {"vault sync " + f.id(), "vault storage probe " + f.id(),
                                   "vault sync reconcile " + f.id() + " --allow-list-scan"})
        EXPECT_NE(cli(line + " --remote b2").second.find("paused"), std::string::npos) << line;
    EXPECT_TRUE(f.b->requests().empty());
    // The controller is the last line, for whatever asks the bucket without looking at the remote's state.
    EXPECT_THROW((void)f.b->listObjectKeysPage("", 10), storage::remote_access::Restricted);
    EXPECT_THROW(f.b->deleteObject(gone), storage::remote_access::Restricted);
    EXPECT_EQ(storage::remote_access::state(engine->s3Vault()->refOf(f.remote("b2"))).mode, storage::remote_access::Mode::Full)
        << "its access is as it was set";

    // It is said: by the list and by the server's health.
    const auto listed = cli("vault remote list " + f.id()).second;
    EXPECT_NE(listed.find("--resume"), std::string::npos) << listed;
    const auto reported = [&] {
        return std::ranges::any_of(stats::model::SystemHealth::snapshot().vaultsRemoteUnavailable, [&](const auto& h) {
            return h.vaultId == f.vault && h.remote == "b2" && h.paused;
        });
    };
    EXPECT_TRUE(reported());

    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0);
    EXPECT_EQ(f.remote("b2").state, RemoteState::Active) << "it was active before";
    for (int i = 0; i < 2; ++i) (void)pass(f, "b2");
    EXPECT_TRUE(f.b->current(keyOf(f, "/new.txt")));
    EXPECT_FALSE(f.b->current(gone));
    EXPECT_EQ(trashed(), 0u);
    EXPECT_FALSE(reported());
}

TEST_F(VaultBucketsTest, APauseDuringAPassStopsItAndAFillingBucketStaysFilling) {
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    ASSERT_EQ(cli(f.addLine(" --yes")).first, 0);
    std::filesystem::remove(row(f, "/a.txt")->backing_path);
    // Paused while its pass gets the file from the other bucket.
    const auto engine = f.engine();
    const auto b2 = named("b2");
    const auto& remote = vault::remotes::resolve(*engine, b2);
    engine->setRemoteFetchGate([&](const storage::CloudEngine&, const storage::RemoteFetchRequest&) {
        remote.setState(RemoteState::Paused);
        return std::unique_ptr<storage::RemoteFetchReservation>{};
    });
    const auto task = std::make_shared<sync::Cloud>(engine, remote);
    (*task)();
    ASSERT_EQ(remote.state(), RemoteState::Paused);
    ASSERT_TRUE(task->event);
    EXPECT_EQ(task->event->status, sync::model::Event::Status::STALLED) << task->event->error_message;
    EXPECT_NE(task->event->stall_reason.find("paused"), std::string::npos) << task->event->stall_reason;
    EXPECT_FALSE(f.b->current(keyOf(f, "/a.txt")));
    EXPECT_FALSE(db::query::vault::Remote::finishFilling(remote.ref())) << "a pass that ends late doesn't resume it";

    ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --resume").first, 0);
    EXPECT_EQ(f.remote("b2").state, RemoteState::Filling) << "it never held everything";
    fill(f);
}

TEST_F(VaultBucketsTest, SettingsAreCheckedAndKept) {
    const auto f = withTwo();
    EXPECT_EQ(cli("vault remote set " + f.id() + " b2 --read-rank 0").first, 0);
    EXPECT_EQ(f.remote("b2").read_rank, std::optional(0));
    EXPECT_EQ(cli("vault remote set " + f.id() + " b2 --read-rank auto").first, 0);
    EXPECT_EQ(f.remote("b2").read_rank, std::nullopt);
    for (const std::string bad : {" b2", " b2 --read-rank -1", " b2 --read-rank 1001", " b2 --read-rank soon",
                                  " b2 --pause --resume", " b2 --tier deep_archive", " r2 --pause"})
        EXPECT_NE(cli("vault remote set " + f.id() + bad).first, 0) << bad;
    EXPECT_EQ(f.remote("b2").state, RemoteState::Active);
    EXPECT_EQ(cli("vault remote set " + f.id() + " aws --tier standard_ia").first, 0);
    EXPECT_EQ(f.remote("aws").storage_tier_id, std::optional<std::string>("standard_ia"));
    EXPECT_EQ(cli("vault remote set " + f.id() + " aws --tier default").first, 0);
    EXPECT_EQ(f.remote("aws").storage_tier_id, std::nullopt);

    const auto session = test::parity::ws(superUser);
    EXPECT_EQ(codeOf([&] { (void)WsKeys::remoteSet(json{{"vault_id", f.vault}, {"paused", true}}, session); }),
              "remote_required");
    const auto id = f.remote("aws").id;
    EXPECT_EQ(WsKeys::remoteSet(json{{"vault_id", f.vault}, {"remote_id", id}, {"read_rank", 2}}, session)
                  .at("remote").at("read_rank"), 2);
    EXPECT_TRUE(WsKeys::remoteSet(json{{"vault_id", f.vault}, {"remote_id", id}, {"read_rank", nullptr}}, session)
                    .at("remote").at("read_rank").is_null());
}

// ---- taking one away ------------------------------------------------------------------------------------------------

TEST_F(VaultBucketsTest, RemovingReportsFirstAndThenForgetsTheBucketWithoutTouchingIt) {
    const auto f = withTwo({"/a.txt", "/b.txt"});
    const auto id = f.remote("b2").id;
    const auto kept = f.b->keys();
    ASSERT_GT(mentions(id), 0u);
    const auto report = cli("vault remote remove " + f.id() + " b2");
    EXPECT_EQ(report.first, 0) << report.second;
    EXPECT_NE(report.second.find("Add --confirm " + f.name), std::string::npos) << report.second;
    EXPECT_NE(report.second.find("Nothing was changed."), std::string::npos) << report.second;
    EXPECT_NE(cli("vault remote remove " + f.id() + " b2 --confirm someone-else").first, 0);
    EXPECT_NE(cli("vault remote detach " + f.id() + " --confirm " + f.name).second.find("remove all but one first"),
              std::string::npos);
    EXPECT_EQ(f.remote("b2").state, RemoteState::Active);
    EXPECT_EQ(audited("vault.remote.remove", f), 0u);

    const auto done = take(f, "b2");
    EXPECT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    EXPECT_EQ(rows(f), 1u);
    EXPECT_EQ(mentions(id), 0u);
    EXPECT_EQ(audited("vault.remote.remove", f), 1u);
    EXPECT_EQ(audited("vault.remote.remove.cutover", f), 1u);
    const auto status = cli("vault remote status " + f.id()).second;
    EXPECT_NE(status.find("removal of remote b2"), std::string::npos) << status;
    EXPECT_NE(status.find("left in place"), std::string::npos) << status;
    EXPECT_EQ(status.find("local vault"), std::string::npos) << status;

    write(f, "/c.txt", "later");
    (void)pass(f, "aws");
    EXPECT_TRUE(f.a->current(keyOf(f, "/c.txt")));
    EXPECT_TRUE(f.b->requests().empty()) << "not even a listing";
    EXPECT_EQ(f.b->keys(), kept);
    EXPECT_THROW((void)f.b->listObjectKeysPage("", 10), storage::remote_access::Restricted) << "what still knows it, too";

    const auto last = cli("vault remote remove " + f.id() + " aws --confirm " + f.name);
    EXPECT_NE(last.first, 0);
    EXPECT_NE(last.second.find("vh vault remote detach"), std::string::npos) << last.second;
}

// What a vault shows as "its bucket" is the one that is left, and what waited for the other one only is finished.
TEST_F(VaultBucketsTest, RemovingTheFirstBucketPutsTheOtherInItsPlace) {
    const auto f = withTwo({"/a.txt", "/gone.txt"});
    evict(f, "/a.txt");
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --pause").first, 0);
    ASSERT_EQ(cli("fs rm " + f.id() + " /gone.txt").first, 0);
    for (int i = 0; i < 2; ++i) (void)pass(f, "b2");
    const auto trashed = [&] {
        return count("SELECT count(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL", pqxx::params{f.vault});
    };
    ASSERT_EQ(trashed(), 1u) << "the paused bucket still has it";
    forget(f);

    const auto done = take(f, "aws");
    ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    EXPECT_EQ(trashed(), 0u);
    EXPECT_TRUE(f.a->requests().empty()) << "paused or not, it is not asked";
    const auto seen = WsVaults::get(json{{"id", f.vault}}, test::parity::ws(superUser)).at("vault");
    EXPECT_EQ(seen.at("bucket"), f.bucketB);
    EXPECT_EQ(seen.at("api_key_id"), f.keyB);
    EXPECT_EQ(read(f, "/a.txt"), "content of /a.txt") << "from the bucket that is left";
    write(f, "/new.txt", "alone");
    (void)pass(f, "b2");
    EXPECT_TRUE(f.b->current(keyOf(f, "/new.txt")));
}

TEST_F(VaultBucketsTest, TheOnlyCopyOfAFileKeepsItsBucketUntilItIsFetched) {
    const auto f = fixture();
    write(f, "/only.txt", "in the first bucket alone");
    write(f, "/here.txt", "on disk too");
    (void)pass(f, "aws");
    ASSERT_EQ(cli(f.addLine(" --name b2 --yes")).first, 0);
    evict(f, "/only.txt");
    forget(f);
    const auto text = refusal(f, "aws");
    EXPECT_NE(text.find("1 file(s)"), std::string::npos) << text;
    EXPECT_NE(text.find("/only.txt"), std::string::npos) << text;
    EXPECT_EQ(text.find("/here.txt"), std::string::npos) << text;
    EXPECT_NE(text.find("--fetch-first"), std::string::npos) << text;
    EXPECT_EQ(f.remote("aws").state, RemoteState::Active);
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --pause").first, 0);
    EXPECT_NE(refusal(f, "aws", " --fetch-first").find("--resume"), std::string::npos);
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --resume").first, 0);

    const auto done = take(f, "aws", " --fetch-first");
    ASSERT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
    ASSERT_EQ(f.a->requests().size(), 1u);
    EXPECT_EQ(f.a->requests().front().op, VersionedBucket::Op::Get) << "read once, never written to";
    EXPECT_EQ(read(f, "/only.txt"), "in the first bucket alone");
    EXPECT_FALSE(f.b->current(keyOf(f, "/only.txt")));

    // The bucket that is left was still being filled: it goes on, and a mirror it could win is refused until then.
    EXPECT_NE(codeOf([&] {
        (void)ops::vaults::update(superUser, {.id = f.vault, .sync = {.strategy = "mirror", .conflict_policy = "keep_remote"}});
    }).find("still being filled"), std::string::npos);
    fill(f);
    EXPECT_TRUE(f.b->current(keyOf(f, "/only.txt")));
}

TEST_F(VaultBucketsTest, TheOnlyCopyOfATrashedFileOrAnEarlierVersionKeepsItsBucketToo) {
    const auto f = withTwo({"/a.txt", "/old.txt"});
    const auto b2 = f.remote("b2").id;
    evict(f, "/old.txt");
    const auto key = keyOf(f, "/old.txt");
    ASSERT_EQ(cli("fs rm " + f.id() + " /old.txt").first, 0);
    EXPECT_EQ(cliJson("vault remote remove " + f.id() + " b2").at("blockers").size(), 0u) << "the other bucket has it too";
    db::query::sync::RemoteObjectIndex::deleteKey({.vault_id = f.vault, .id = b2}, key);
    EXPECT_NE(refusal(f, "aws").find("in the trash"), std::string::npos);
    for (const auto* remote : {"aws", "b2"}) (void)pass(f, remote);   // the trash is emptied
    EXPECT_EQ(cliJson("vault remote remove " + f.id() + " aws").at("blockers").size(), 0u);

    db::Transactions::exec("test_vault_buckets::version", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO file_versions (vault_id, file_id, version_number, size_bytes, path, rel_path, origin, "
                 "upstream_state, upstream_key, upstream_version_id) VALUES ($1, $2, 99, 5, '/a.txt', 'a.txt', 'version', "
                 "'sent', 'o/x', 'v1')", pqxx::params{f.vault, row(f, "/a.txt")->id});
    });
    EXPECT_NE(refusal(f, "aws", " --fetch-first").find("earlier version"), std::string::npos);
    EXPECT_EQ(cliJson("vault remote remove " + f.id() + " b2").at("blockers").size(), 0u) << "it was sent before b2 was there";
}

TEST_F(VaultBucketsTest, OnlyArchivedCopiesLeftIsConfirmedByName) {
    const auto f = withTwo({"/tapes.mkv"}, "deep_archive");
    ASSERT_TRUE(f.a->current(keyOf(f, "/tapes.mkv"))->archived());
    EXPECT_EQ(cliJson("vault remote remove " + f.id() + " b2").at("blockers").size(), 0u) << "it is on disk";
    evict(f, "/tapes.mkv");
    const auto report = cliJson("vault remote remove " + f.id() + " b2");
    ASSERT_EQ(report.at("blockers").size(), 1u);
    EXPECT_EQ(report.at("blockers").at(0).at("code"), "only_archived_copies");
    EXPECT_EQ(report.at("plan").at("only_archived").at("paths"), json::array({"/tapes.mkv"}));
    EXPECT_NE(refusal(f, "b2").find("--archived-ok"), std::string::npos);
    EXPECT_EQ(cliJson("vault remote remove " + f.id() + " aws").at("blockers").size(), 0u) << "B2 can be read";
    EXPECT_EQ(take(f, "b2", " --archived-ok").state, vault::remote::detach::State::Done);
    EXPECT_TRUE(f.b->requests().empty());
}

// Whatever state it is in, and whether it answers or not.
TEST_F(VaultBucketsTest, AMistakenAddCanAlwaysBeUndone) {
    for (const std::string how : {"filling", "paused", "restricted"}) {
        SCOPED_TRACE(how);
        const auto f = fixture();
        write(f, "/a.txt", "alpha");
        (void)pass(f, "aws");
        ASSERT_EQ(cli(f.addLine(" --name b2 --yes")).first, 0);
        if (how == "paused") {
            ASSERT_EQ(cli("vault remote set " + f.id() + " b2 --pause").first, 0);
        } else if (how == "restricted") {
            ASSERT_EQ(cli("vault remote access " + f.id() + " --set none --remote b2").first, 0);
        }
        forget(f);
        f.b->failNext(VersionedBucket::Op::Any, VersionedBucket::Failure::Http503, 200);
        const auto done = take(f, "b2");
        EXPECT_EQ(done.state, vault::remote::detach::State::Done) << done.error.value_or("");
        EXPECT_EQ(rows(f), 1u);
        EXPECT_TRUE(f.b->requests().empty());
    }
}

TEST_F(VaultBucketsTest, ARemovalWaitsForPassesAndGoesOnAfterACrashOrAFailure) {
    namespace rd = vault::remote::detach;
    const auto f = fixture();
    write(f, "/a.txt", "alpha");
    (void)pass(f, "aws");
    ASSERT_EQ(cli(f.addLine(" --name b2 --yes")).first, 0);   // /a.txt is on disk and in aws only
    const auto aws = f.engine()->s3Vault()->refOf(f.remote("aws")), b2 = f.engine()->s3Vault()->refOf(f.remote("b2"));
    const auto& controller = runtime::Deps::get().syncController;
    const auto backing = row(f, "/a.txt")->backing_path;
    const auto good = std::filesystem::temp_directory_path() / ("vb_copy_" + tag());
    std::filesystem::copy_file(backing, good);
    std::filesystem::resize_file(backing, std::filesystem::file_size(backing) - 1);

    // The copy that would be the only one is damaged: nothing goes, and the bucket is used as before.
    const auto damaged = take(f, "aws");
    EXPECT_EQ(damaged.state, rd::State::Failed);
    EXPECT_EQ(f.remote("aws").state, RemoteState::Active);
    EXPECT_EQ(storage::remote_access::mode(aws), storage::remote_access::Mode::Full);
    EXPECT_NE(cli("vault remote status " + f.id()).second.find("syncs as before"), std::string::npos);
    std::filesystem::copy_file(good, backing, std::filesystem::copy_options::overwrite_existing);
    std::filesystem::remove(good);

    // Started again beside a running pass: it waits, and writes to the bucket have stopped already.
    ASSERT_TRUE(controller->tryAcquirePass(b2));
    EXPECT_TRUE(take(f, "aws").busy);
    EXPECT_EQ(f.remote("aws").state, RemoteState::Removing);
    EXPECT_EQ(storage::remote_access::mode(aws), storage::remote_access::Mode::ReadOnly);
    EXPECT_NE(cli("vault remote set " + f.id() + " aws --resume").second.find("is being removed"), std::string::npos);
    controller->releasePass(b2);

    // Aborted: it is used again.
    ASSERT_EQ(cli("vault remote abort " + f.id() + " --confirm " + f.name).first, 0);
    (void)rd::runAbort(f.vault);
    EXPECT_EQ(f.remote("aws").state, RemoteState::Active);
    EXPECT_EQ(audited("vault.remote.remove.aborted", f), 1u);

    // A crash right after the database switched: the next run brings the engine in line.
    ASSERT_EQ(cli("vault remote remove " + f.id() + " aws --confirm " + f.name).first, 0);
    const auto crashed = removal(f, [](const std::string_view step) {
        if (step == "cutover") throw std::runtime_error("crash");
    });
    EXPECT_EQ(crashed.state, rd::State::Cutover);
    EXPECT_EQ(removal(f).state, rd::State::Done);
    EXPECT_EQ(rows(f), 1u);
    EXPECT_EQ(f.engine()->remotes().size(), 1u);
}

// ---- each bucket alone gives the vault back -------------------------------------------------------------------------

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

    // Through `vh vault recover`'s operation, from one bucket.
    static ops::vault_recover::Result recover(const std::string& bucketName, const std::shared_ptr<VersionedBucket>& bucket,
                                              const unsigned int apiKey, const json* exported, const json* kit = nullptr) {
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
        ops::vault_recover::Request request;
        request.api_key_id = apiKey;
        request.bucket = bucketName;
        request.exported = exported;
        request.kit = kit;
        return ops::vault_recover::recover(superUser, request, ops::vault_keys::Channel::Cli);
    }
};

TEST_F(VaultBucketsRecoveryTest, EitherBucketAloneGivesTheWholeVaultBack) {
    for (const bool first : {true, false}) {
        SCOPED_TRACE(first ? "AWS-like" : "B2-like");
        const auto f = withTwo({"/a.txt", "/b.txt"});
        const auto uid = db::query::vault::Vault::getVault(f.vault)->uid;
        const auto keyA = f.remote("aws").api_key_id;
        const auto exported = exportOf(f);
        lose(f.vault);
        const auto r = recover(first ? f.bucketA : f.bucketB, first ? f.a : f.b, first ? keyA : f.keyB, &exported);
        ASSERT_TRUE(r.written) << r.report.dump(2);
        EXPECT_EQ(r.mode, "canonical") << r.report.dump(2);
        EXPECT_FALSE(r.report.at("published_at").is_null());
        Fixture back = f;
        back.vault = *r.vault_id;
        EXPECT_EQ(db::query::vault::Vault::getVault(back.vault)->uid, uid);
        EXPECT_EQ(rows(back), 1u);
        forget(f);
        for (const auto* path : {"/a.txt", "/b.txt"}) EXPECT_EQ(read(back, path), std::string("content of ") + path);
        EXPECT_TRUE((first ? f.b : f.a)->requests().empty()) << "the other bucket isn't needed";

        // The other one still holds the vault: it isn't added over, and nothing in it changes.
        const auto& other = first ? f.b : f.a;
        const auto kept = other->keys();
        buckets[f.bucketA] = f.a;
        const auto [code, text] = cli("vault remote add " + back.id() + " --api-key " + std::to_string(first ? f.keyB : keyA) +
                                      " --bucket " + (first ? f.bucketB : f.bucketA) + " --yes");
        EXPECT_NE(code, 0);
        EXPECT_NE(text.find("already holds this vault's files"), std::string::npos) << text;
        EXPECT_NE(text.find("isn't possible yet"), std::string::npos) << text;
        EXPECT_EQ(other->keys(), kept);
        EXPECT_EQ(rows(back), 1u);
    }
}

TEST_F(VaultBucketsRecoveryTest, ABucketThatWasBehindGivesItsLastPublishAndArchivedFilesStayArchived) {
    const auto f = withTwo({"/a.txt"}, "deep_archive");
    ASSERT_EQ(cli("vault remote set " + f.id() + " aws --pause").first, 0);
    write(f, "/later.txt", "after the first bucket stopped");
    (void)pass(f, "b2");
    const auto published = db::query::sync::Manifest::state(f.engine()->s3Vault()->refOf(f.remote("aws")));
    const auto keyA = f.remote("aws").api_key_id;
    const auto exported = exportOf(f);
    lose(f.vault);
    forget(f);
    const auto r = recover(f.bucketA, f.a, keyA, &exported);
    ASSERT_TRUE(r.written) << r.report.dump(2);
    EXPECT_EQ(r.report.at("epoch"), *published.epoch);
    EXPECT_FALSE(r.report.at("published_at").is_null());
    Fixture back = f;
    back.vault = *r.vault_id;
    ASSERT_TRUE(row(back, "/a.txt"));
    EXPECT_FALSE(row(back, "/later.txt")) << "never reached this bucket";
    const auto archived = cli("fs restore " + back.id() + " /a.txt").second;
    EXPECT_NE(archived.find("DEEP_ARCHIVE"), std::string::npos) << archived;
    EXPECT_THROW((void)read(back, "/a.txt"), storage::ContentArchived);
}

// A kit has room for one chain position, the first bucket's. Against the other bucket it is about nothing: refused, and
// the refusal says what that can mean and what works.
TEST_F(VaultBucketsRecoveryTest, AKitsCheckpointIsAboutTheFirstBucketOnly) {
    const auto f = withTwo({"/a.txt"});
    const auto status = ops::vault_keys::status(superUser, f.vault).front();
    const auto epochOf = [&](const char* remote) {
        return *db::query::sync::Manifest::state(f.engine()->s3Vault()->refOf(f.remote(remote))).epoch;
    };
    ASSERT_TRUE(status.checkpoint);
    ASSERT_EQ(status.checkpoint->epoch, epochOf("aws"));
    const auto keyA = f.remote("aws").api_key_id;
    vl::keykit::KitVault entry;
    entry.vault_uid = *db::query::vault::Vault::getVault(f.vault)->uid;
    entry.origin_node_id = status.node_id;
    entry.origin_vault_id = f.vault;
    for (const auto& k : status.attestation_public_keys)
        entry.attestation_public_keys.push_back({k.key_id, crypto::util::b64_decode(k.public_key)});
    const auto b2 = epochOf("b2");
    entry.checkpoint = vl::keykit::KitCheckpoint{b2, status.checkpoint->root_sha256, std::nullopt};   // the same epoch there
    const auto seed = vl::keykit::RecoverySeed::generate().text();
    const auto exported = exportOf(f);
    const auto kitWith = [&](const std::optional<vl::keykit::KitCheckpoint>& checkpoint) {
        auto e = entry;
        e.checkpoint = checkpoint;
        return vl::keykit::toJson(vl::keykit::Kit{vl::keykit::RecoverySeed::parse(seed), {e}});
    };
    const auto same = kitWith(entry.checkpoint);
    const auto own = kitWith(vl::keykit::KitCheckpoint{status.checkpoint->epoch, status.checkpoint->root_sha256, std::nullopt});
    const auto without = kitWith(std::nullopt);
    lose(f.vault);
    std::string text;
    try {
        (void)recover(f.bucketB, f.b, f.keyB, &exported, &same);
        ADD_FAILURE() << "accepted another bucket's chain position";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, "fork");
        text = e.what();
    }
    EXPECT_NE(text.find("about the first of them only"), std::string::npos) << text;
    EXPECT_TRUE(recover(f.bucketB, f.b, f.keyB, &exported, &without).written);
    lose(static_cast<uint32_t>(count("SELECT vault_id FROM vault_remote WHERE bucket = $1", pqxx::params{f.bucketB})));
    const auto r = recover(f.bucketA, f.a, keyA, &exported, &own);
    EXPECT_EQ(r.report.at("freshness"), "verified") << "it is this bucket's";
}

}
