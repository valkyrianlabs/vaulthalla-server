// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// The record of fixes (migration 230): once per incident, what became of each, that nothing a person configured and no file changes,
// and what the findings, the timeline, ws and vh say of them.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "config/Registry.hpp"
#include "db/query/fixes/Fix.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/sync/Event.hpp"
#include "diag/rules/Service.hpp"
#include "ops/Fixes.hpp"
#include "ops/Health.hpp"
#include "ops/Roles.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "sync/Controller.hpp"
#include "sync/Local.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/pqxx>

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace vh::test_fix_rules_db {

using json = nlohmann::json;
using Store = db::query::fixes::Fix;
using State = diag::rules::Fix::State;
using diag::Code;

class FixDb : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<rbac::identities::User> owner, stranger;
    inline static std::filesystem::path previousConfigPath;
    inline static unsigned int made = 0;
    std::uint32_t vaultId = 0, remoteId = 0, keyId = 0;
    std::shared_ptr<sync::Controller> previous;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("fix_rules")) return;
        // Settings are saved to a private copy, never the tree's config.yaml.
        previousConfigPath = paths::configPath;
        if (std::filesystem::exists(previousConfigPath)) std::filesystem::copy_file(previousConfigPath, root / "config.yaml");
        paths::configPath = root / "config.yaml";
        owner = test::identities::createUser("fx_owner", db::query::rbac::role::Admin::get("unprivileged"), "fx_owner@vaulthalla.test");
        stranger = test::identities::createUser("fx_stranger", db::query::rbac::role::Admin::get("unprivileged"), "fx_stranger@vaulthalla.test");
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        paths::configPath = previousConfigPath;
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        previous = runtime::Deps::get().syncController;
        sql("TRUNCATE sync_event, diag_fix CASCADE");
        vaultId = ops::vaults::create(superUser, {.name = "fx_" + std::to_string(++made), .type = vault::model::VaultType::Local, .owner_id = owner->id})->id;
        (void)ops::roles::assignVaultRole(superUser, {.target = {.vault_id = vaultId, .subject = {.type = "user", .id = owner->id}},
                                                      .role = "manager"});
        owner = identities::manager().user(owner->id);
        const auto row = sql("WITH k AS (INSERT INTO api_keys (user_id, name, provider, region, endpoint, access_key, encrypted_secret_access_key, iv) "
                             "VALUES ($1, $3::text, 'AWS', 'us-east-1', 'https://s3.us-east-1.amazonaws.com', $3::text, '\\x00', '\\x00') RETURNING id) "
                             "INSERT INTO vault_remote (vault_id, api_key_id, bucket, name) SELECT $2, id, $3::text, $3::text FROM k RETURNING id, api_key_id",
                             pqxx::params{superUser->id, vaultId, "fx-bucket-" + std::to_string(made)});
        remoteId = row[0][0].as<std::uint32_t>();
        keyId = row[0][1].as<std::uint32_t>();
    }
    void TearDown() override {
        if (IsSkipped()) return;
        runtime::Deps::get().syncController = previous;
        sql("TRUNCATE sync_event, diag_fix CASCADE");
        sql("DELETE FROM vault_remote WHERE vault_id = $1", pqxx::params{vaultId});
        Suite::TearDown();
    }

    static pqxx::result sql(const std::string& statement, const pqxx::params& params = {}) {
        return db::Transactions::exec("test sql", [&](pqxx::work& txn) { return txn.exec(statement, params); });
    }

    std::uint64_t run(const int ago, const std::string& status, const std::optional<Code> code = {}, const std::string& region = {}) const {
        const auto failure = code ? std::optional(diag::stored(diag::failure({.code = *code, .upstream = diag::upstream(400, "X", "", region)},
                                                                             diag::Stage::Upload, "")))
                                  : std::nullopt;
        return sql("INSERT INTO sync_event (vault_id, remote_id, status, timestamp_begin, timestamp_end, heartbeat_at, error_message, failure) VALUES ($1, $2, $3::text, "
                   "now() - make_interval(secs => $4), CASE WHEN $3::text = 'running' THEN NULL ELSE now() - make_interval(secs => $4) END, "
                   "now() - make_interval(secs => $4), CASE WHEN $3::text = 'error' THEN 'PUT private/taxes.pdf' END, $5::jsonb) RETURNING id",
                   pqxx::params{vaultId, remoteId, status, ago, failure}).one_field_ref().as<std::uint64_t>();
    }

    diag::rules::Trouble trouble() const {
        const auto all = Store::troubles(vaultId);
        EXPECT_EQ(all.size(), 1u);
        return all.empty() ? diag::rules::Trouble{} : all.front();
    }
    static std::uint64_t claimed(const diag::rules::Rule& rule, const diag::rules::Trouble& t) { return Store::claim(rule, t).value_or(0); }

    static void automatic(const bool on) {
        auto config = config::Registry::get();
        config.fixes.automatic = on;
        config::Registry::save(config);
    }

    // A sync is planned for the bucket, as in a server that runs.
    void plan() const {
        const auto controller = std::make_shared<sync::Controller>();
        const auto task = std::make_shared<sync::Local>();
        task->engine = std::make_shared<storage::Engine>();
        task->engine->vault = std::make_shared<vault::model::Vault>();
        task->engine->vault->id = vaultId;
        task->next_run = std::chrono::system_clock::now() + std::chrono::hours(1);
        controller->requeue(task);
        runtime::Deps::get().syncController = controller;
    }
};

TEST_F(FixDb, ATroubleIsTheNewestRunOfABucketInUse) {
    EXPECT_TRUE(Store::troubles(vaultId).empty()) << "nothing ran yet";
    run(900, "success");
    EXPECT_TRUE(Store::troubles(vaultId).empty());
    run(800, "stalled", Code::ManifestConflict);
    const auto last = run(700, "error", Code::NetTimeout);
    run(650, "cancelled");
    run(20, "running");
    const auto t = trouble();
    EXPECT_EQ(t.run_id, last) << "one that runs, and one the server's stop ended, say nothing";
    EXPECT_EQ(t.runs, 2u);
    EXPECT_EQ(t.remote, (vault::model::RemoteRef{.vault_id = vaultId, .id = remoteId}));
    ASSERT_TRUE(t.failure && t.key);
    EXPECT_EQ(t.failure->code, Code::NetTimeout);
    EXPECT_EQ(t.key->buckets, 1u);
    EXPECT_TRUE(t.remote_name.empty()) << "it has only one";

    sql("UPDATE vault_remote SET state = 'paused' WHERE id = $1", pqxx::params{remoteId});
    EXPECT_TRUE(Store::troubles(vaultId).empty()) << "a person paused it";
    sql("UPDATE vault_remote SET state = 'active' WHERE id = $1", pqxx::params{remoteId});
    sql("UPDATE sync SET enabled = FALSE WHERE vault_id = $1", pqxx::params{vaultId});
    EXPECT_TRUE(Store::troubles(vaultId).empty()) << "a person switched its sync off";
    sql("UPDATE sync SET enabled = TRUE WHERE vault_id = $1", pqxx::params{vaultId});

    const auto stuck = run(600, "running");
    EXPECT_EQ(trouble().run_id, last);
    sql("UPDATE sync_event SET heartbeat_at = now() - interval '61 minutes' WHERE id = $1", pqxx::params{static_cast<std::int64_t>(stuck)});
    EXPECT_EQ(trouble().kind, diag::rules::Trouble::Kind::StandsStill);
    EXPECT_GE(trouble().quiet, std::chrono::minutes(61));
}

TEST_F(FixDb, OncePerIncidentUntilASyncSucceeded) {
    const auto& rule = *diag::rules::find("outage_cleared");
    run(5000, "error", Code::NetTimeout);
    ASSERT_TRUE(Store::claimable(rule, trouble()));
    const auto id = claimed(rule, trouble());
    ASSERT_NE(id, 0u);
    EXPECT_FALSE(Store::claimable(rule, trouble()));
    EXPECT_EQ(claimed(rule, trouble()), 0u);
    EXPECT_TRUE(Store::settle().empty()) << "no sync ended since";

    run(4000, "cancelled");
    EXPECT_TRUE(Store::settle().empty()) << "that one says nothing";
    run(3000, "error", Code::S3AccessDenied);
    const auto settled = Store::settle();
    ASSERT_EQ(settled.size(), 1u);
    EXPECT_EQ(settled[0].state, State::NotHelped);
    ASSERT_TRUE(settled[0].after);
    EXPECT_EQ(settled[0].after->code, Code::S3AccessDenied);
    EXPECT_TRUE(Store::settle().empty()) << "told once";

    run(2000, "error", Code::NetTimeout);
    sql("UPDATE diag_fix SET applied_at = now() - interval '3 days'");
    EXPECT_EQ(claimed(rule, trouble()), 0u) << "days later it is still the same incident";
    ASSERT_EQ(Store::ofOpenIncidents().size(), 1u);

    run(1000, "success");
    EXPECT_TRUE(Store::ofOpenIncidents().empty());
    run(500, "error", Code::NetTimeout);
    EXPECT_NE(claimed(rule, trouble()), 0u) << "another incident";
    run(100, "success");
    EXPECT_EQ(Store::settle().at(0).state, State::Fixed);
    EXPECT_EQ(Store::helpedSince(std::chrono::hours(24)).size(), 1u);
    run(50, "error", Code::NetTimeout);
    EXPECT_EQ(claimed(rule, trouble()), 0u) << "not twice within an hour, however it flaps";
    sql("UPDATE diag_fix SET applied_at = now() - interval '61 minutes'");
    EXPECT_NE(claimed(rule, trouble()), 0u);
}

// The whole of what an automatic fix does to the database, against every table that holds settings or files.
TEST_F(FixDb, AnAutomaticFixChangesNoSettingAndNoFile) {
    plan();
    const auto everything = [&] {
        std::string out;
        for (const auto& row : sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT IN ('diag_fix', 'audit_log') ORDER BY 1")) {
            const auto table = row[0].as<std::string>();
            out += table + "=" + sql("SELECT count(*) || ':' || COALESCE(md5(string_agg(t::text, '|' ORDER BY t::text)), '') FROM " + table + " t")
                                     .one_field_ref().as<std::string>() + "\n";
        }
        return out;
    };
    for (const auto code : {Code::ManifestConflict, Code::NetTimeout, Code::S3ExpiredCredentials}) {
        sql("TRUNCATE sync_event, diag_fix CASCADE");
        run(300, "error", code);
        if (code == Code::S3ExpiredCredentials)
            sql("UPDATE api_keys SET auth = 'roles_anywhere', roles_anywhere = '{}', access_key = '', encrypted_secret_access_key = NULL, iv = NULL WHERE id = $1",
                pqxx::params{keyId});
        const auto before = everything();
        auto hands = diag::rules::serverHands();
        std::vector<std::string> did;
        hands.nextSyncIn = [](auto) { return std::optional(std::chrono::seconds(3600)); };
        hands.answers = [](const auto&) { return true; };
        hands.signIn = [&](const auto&) { did.emplace_back("sign in"); };
        hands.syncNow = [&](auto, bool) { did.emplace_back("sync"); return true; };
        diag::rules::Watch watch(hands);
        watch.pass({});
        watch.pass(diag::rules::Watch::Clock::time_point(std::chrono::minutes(2)));
        EXPECT_EQ(did.empty() ? "" : did.back(), "sync") << diag::entryOf(code).id;
        EXPECT_EQ(everything(), before) << diag::entryOf(code).id;
        EXPECT_EQ(sql("SELECT count(*) FROM diag_fix").one_field_ref().as<int>(), 1);
    }
}

TEST_F(FixDb, TheFindingTheTimelineAndTheTrailTellIt) {
    for (const int ago : {400, 300, 200}) run(ago, "error", Code::NetTimeout);
    const auto& rule = *diag::rules::find("outage_cleared");
    const auto id = claimed(rule, trouble());
    diag::rules::tell(*Store::get(id));
    const auto finding = [&] {
        const auto health = ops::health::list(superUser);
        for (const auto& f : health.at("findings"))
            if (f.at("class") == "system.storage.sync_failing") return f;
        return json{{"fixes", json::array()}};
    };
    ASSERT_EQ(finding().at("fixes").size(), 1u) << finding();
    EXPECT_EQ(finding().at("fixes")[0].at("state"), "trying");

    run(100, "error", Code::NetTimeout);
    for (const auto& fix : Store::settle()) diag::rules::tell(fix);
    EXPECT_EQ(finding().at("fixes")[0].at("said"), "Tried to sync at once, as the provider answered again. It did not help.");
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerDiagCommands(router);
    protocols::shell::commands::registerHealthCommands(router);
    for (const auto* command : {"diag", "diag explain system.storage.sync_failing", "health"})
        EXPECT_TRUE(test::parity::cli(*router, command, superUser).second.contains("as the provider answered again. It did not help.")) << command;
    EXPECT_EQ(finding().at("severity"), "error") << "a try changes nothing about what is wrong";

    run(50, "success");
    EXPECT_TRUE(finding().at("fixes").empty());
    const auto events = ops::health::events(superUser, {}).at("events");
    const auto told = std::ranges::find_if(events, [](const auto& e) { return e.at("kind") == "fix"; });
    ASSERT_NE(told, events.end());
    EXPECT_EQ(told->at("action"), "outage_cleared");
    EXPECT_TRUE(told->at("actor").is_null());
    EXPECT_TRUE(told->at("message").get<std::string>().ends_with("It did not help.")) << *told;
    EXPECT_EQ(told->at("vault_id"), vaultId);
}

TEST_F(FixDb, AnOfferIsAppliedByWhoMayStartASync) {
    plan();
    automatic(false);
    sql("DELETE FROM vault_remote WHERE vault_id = $1", pqxx::params{vaultId});   // the planned sync is a local vault's
    const auto failed = sql("INSERT INTO sync_event (vault_id, status, timestamp_begin, timestamp_end, error_message, failure) VALUES ($1, 'error', now(), now(), 'x', "
                            "$2::jsonb) RETURNING id",
                            pqxx::params{vaultId, diag::stored(diag::failure({.code = Code::ManifestConflict}, diag::Stage::Manifest, ""))})
                            .one_field_ref().as<std::uint64_t>();
    const ops::fixes::Target target{.rule = "plan_again", .vault_id = vaultId};
    EXPECT_THROW((void)ops::fixes::apply(stranger, target), ops::Denied);
    EXPECT_THROW((void)ops::fixes::offeredFor(stranger, std::to_string(failed)), ops::NotFound) << "nor learns that the run is there";
    EXPECT_THROW((void)ops::fixes::apply(owner, {.rule = "nonsense", .vault_id = vaultId}), ops::NotFound);
    EXPECT_THROW((void)ops::fixes::apply(owner, {.rule = "restart_sync", .vault_id = vaultId}), ops::Conflict) << "another cause";
    EXPECT_EQ(sql("SELECT count(*) FROM diag_fix").one_field_ref().as<int>(), 0);

    const auto router = test::parity::shellRouter();
    protocols::shell::commands::registerDiagCommands(router);
    EXPECT_NE(test::parity::cli(*router, "diag fix " + std::to_string(failed), stranger).first, 0);
    const auto [code, text] = test::parity::cli(*router, "diag fix " + std::to_string(failed), owner);
    EXPECT_EQ(code, 0) << text;
    EXPECT_TRUE(text.contains("Trying to read the bucket's state again and sync at once.")) << text;
    EXPECT_THROW((void)ops::fixes::apply(owner, target), ops::Conflict) << "it is being tried";
    const auto row = Store::ofOpenIncidents().at(0);
    EXPECT_EQ(row.by, "fx_owner");
    EXPECT_FALSE(row.automatic);

    const auto [listed, rules] = test::parity::cli(*router, "diag rules", superUser);
    EXPECT_EQ(listed, 0);
    EXPECT_TRUE(rules.contains("plan_again  (offered)")) << rules;
    EXPECT_TRUE(rules.contains("Nothing is done by itself")) << rules;
    EXPECT_TRUE(rules.contains("Applied 1 time, helped 0.")) << rules;
    EXPECT_NE(test::parity::cli(*router, "diag rules", owner).first, 0) << "it needs admin.stats.view";
    automatic(true);
    EXPECT_TRUE(test::parity::cli(*router, "diag rules", superUser).second.contains("plan_again  (by itself)"));
}

TEST_F(FixDb, TheRegionNeedsTheKeyToo) {
    run(100, "error", Code::S3WrongRegion, "eu-west-1");
    const auto offers = ops::fixes::offeredFor(superUser, "system.storage.sync_failing");
    ASSERT_EQ(offers.size(), 1u);
    EXPECT_EQ(offers[0].value, "eu-west-1");
    EXPECT_TRUE(ops::fixes::mayApply(superUser, offers[0]));
    EXPECT_FALSE(ops::fixes::mayApply(owner, offers[0])) << "the key is not this person's to change";
    EXPECT_THROW((void)ops::fixes::apply(owner, {.rule = "use_region", .vault_id = vaultId}), ops::Denied);
    EXPECT_EQ(sql("SELECT region FROM api_keys WHERE id = $1", pqxx::params{keyId}).one_field_ref().as<std::string>(), "us-east-1");
    EXPECT_EQ(sql("SELECT count(*) FROM diag_fix").one_field_ref().as<int>(), 0);
}

TEST_F(FixDb, ARestartThatCantEndTheOldSyncDidNotHelp) {
    const auto stuck = run(7200, "running");
    const auto& rule = *diag::rules::find("restart_sync");
    ASSERT_TRUE(Store::add(rule, trouble(), "anna"));
    EXPECT_TRUE(Store::settle().empty());
    sql("UPDATE diag_fix SET applied_at = now() - interval '16 minutes'");
    const auto settled = Store::settle();
    ASSERT_EQ(settled.size(), 1u);
    EXPECT_EQ(settled[0].run_id, stuck);
    EXPECT_EQ(diag::rules::sentence(settled[0], "14:03"),
              "Tried at 14:03 by anna to end the sync that stood still and start the next one. It did not help: the old sync did not end, "
              "which only a restart of Vaulthalla can force.");
}

TEST_F(FixDb, OldOnesGoButNotWhatKeepsAnIncidentFromBeingTriedAgain) {
    const auto& rule = *diag::rules::find("outage_cleared");
    run(300, "error", Code::NetTimeout);
    (void)claimed(rule, trouble());
    run(200, "error", Code::NetTimeout);
    (void)Store::settle();
    sql("UPDATE diag_fix SET applied_at = now() - interval '100 days'");
    Store::purge();
    EXPECT_EQ(claimed(rule, trouble()), 0u);
    run(100, "success");
    Store::purge();
    EXPECT_EQ(sql("SELECT count(*) FROM diag_fix").one_field_ref().as<int>(), 0);
}

}
