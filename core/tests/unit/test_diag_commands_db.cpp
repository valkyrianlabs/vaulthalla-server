// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// `vh diag` and the likely causes of findings (ops::diagnose) on a database: what each tells, who may read it, and that reading leaves
// nothing in the audit trail. Times are given, never waited for.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/temp_dir.hpp"
#include "config/Registry.hpp"
#include "db/query/health/FindingEvent.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/vault/Remote.hpp"
#include "diag/Failure.hpp"
#include "health/Findings.hpp"
#include "ops/APIKeys.hpp"
#include "ops/Audit.hpp"
#include "ops/Config.hpp"
#include "ops/Diagnose.hpp"
#include "ops/Error.hpp"
#include "ops/Health.hpp"
#include "ops/Roles.hpp"
#include "ops/Stats.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/commands/all.hpp"
#include "storage/Manager.hpp"
#include "sync/model/Event.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <ctime>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace vh::test_diag_commands_db {

using json = nlohmann::json;
using diag::Code;
using diag::Stage;
using Event = sync::model::Event;
using UserPtr = std::shared_ptr<rbac::identities::User>;
namespace diagnose = ops::diagnose;

const std::string kSecret = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY";

class DiagCommandsDb : public vh::test::db::Suite {
protected:
    inline static UserPtr owner, stranger, watcher;   // watcher: admin.stats.view and nothing else
    inline static std::shared_ptr<protocols::shell::Router> router;
    inline static std::uint32_t vaultId = 0, keyId = 0, remoteId = 0;
    inline static std::uint64_t now = 0;

    static UserPtr user(const std::string& name, const std::string& role) {
        const auto made = test::identities::createUser(name, db::query::rbac::role::Admin::get(role), name + "@clinic.example");
        return vh::identities::manager().user(made->id);
    }

    static void SetUpTestSuite() {
        if (!setUpDbSuite("diag_commands", {.seed = true, .runtime = true})) return;
        router = test::parity::shellRouter();
        protocols::shell::commands::registerDiagCommands(router);
        protocols::shell::commands::registerHealthCommands(router);
        superUser = user("dc_super", "super_admin");
        owner = user("dc_owner", "unprivileged");
        stranger = user("dc_stranger", "unprivileged");
        (void)ops::roles::createAdminRole(superUser, {.name = "dc_stats", .permissions = {.changes = {{"admin.stats.view", true}}}}, "test");
        watcher = user("dc_watcher", "dc_stats");
        vaultId = ops::vaults::create(superUser, {.name = "dc_patients", .type = vault::model::VaultType::Local, .owner_id = owner->id})->id;
        auto key = std::make_shared<vault::model::APIKey>(superUser->id, "dc_key", vault::model::S3Provider::AWS, "AKIATESTACCESSKEY000", kSecret,
                                                          "us-east-1", "https://s3.example.com");
        keyId = runtime::Deps::get().apiKeyManager->addAPIKey(key);
        remoteId = exec("INSERT INTO vault_remote (vault_id, api_key_id, bucket, name) VALUES (" + std::to_string(vaultId) + ", " + std::to_string(keyId) +
                        ", 'dc-scans', 'dc-scans') RETURNING id").one_field_ref().as<std::uint32_t>();
    }
    static void TearDownTestSuite() {
        health::setActiveSourceForTesting({});
        diagnose::setLogDirectoryForTesting({});
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        now = static_cast<std::uint64_t>(std::time(nullptr));
        exec("DELETE FROM sync_event");
        exec("DELETE FROM operations");
        health::setActiveSourceForTesting([] { return std::vector{failing()}; });
    }

    static pqxx::result exec(const std::string& sql) {
        return db::Transactions::exec("test sql", [&](pqxx::work& txn) { return txn.exec(sql); });
    }
    static diag::Failure denied() {
        return diag::failure({.code = Code::S3AccessDenied, .upstream = diag::upstream(403, "AccessDenied", "4TX9")}, Stage::Listing, "listing dc-scans failed");
    }
    static health::Active failing() {
        return {.code = "system.storage.sync_failing", .severity = "error", .title = "Storage", .message = "A vault's syncs fail",
                .why = {.subjects = {{.kind = "vault", .id = std::to_string(vaultId), .name = "dc_patients", .at = now, .failure = denied()}}}};
    }

    // A run that began `ago` seconds ago.
    static std::uint64_t run(const std::uint64_t ago, const std::optional<diag::Failure>& failure) {
        const auto event = std::make_shared<Event>();
        event->vault_id = vaultId;
        event->timestamp_begin = static_cast<std::time_t>(now - ago);
        event->status = Event::Status::RUNNING;
        db::query::sync::Event::create(event);
        event->status = failure ? Event::Status::ERROR : Event::Status::SUCCESS;
        event->timestamp_end = event->timestamp_begin + 5;
        event->failure = failure;
        if (failure) {
            event->error_message = failure->detail;
            diag::addTo(event->failed_operations, "upload", *failure);
        }
        db::query::sync::Event::upsert(event);
        exec("UPDATE sync_event SET remote_id = " + std::to_string(remoteId));
        return exec("SELECT MAX(id) FROM sync_event").one_field_ref().as<std::uint64_t>();
    }

    static std::uint64_t trailSize() {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return exec("SELECT COUNT(*) FROM audit_event").one_field_ref().as<std::uint64_t>();
    }

    static std::pair<int, std::string> vh(const std::string& line, const UserPtr& who) { return test::parity::cli(*router, line, who); }
};

TEST_F(DiagCommandsDb, AChangedKeyBeforeTheFirstFailureIsTheLikelyCause) {
    (void)ops::api_keys::update(superUser, keyId, {.secret_access_key = "another-" + kSecret});
    ASSERT_TRUE(audit::Trail::instance()->flushNow());
    now += 60;   // the failures come after it
    run(0, denied());
    exec("UPDATE sync_event SET timestamp_begin = to_timestamp(" + std::to_string(now) + ")");

    const auto f = diagnose::explain(superUser, "system.storage.sync_failing");
    const auto& first = f.at("likely").at("causes").at(0);
    EXPECT_EQ(first.at("id"), "api_key_changed") << f.at("likely").dump(2);
    EXPECT_EQ(first.at("confidence"), "likely");
    EXPECT_EQ(first.at("look").at("href"), "/credentials");
    EXPECT_EQ(first.at("evidence").at(0).at("value"), "dc_super changed the API key 'dc_key': secret_access_key");
    EXPECT_EQ(f.at("likely").at("missing"), json::array());
    EXPECT_EQ(f.dump().find(kSecret), std::string::npos);

    // Who may not read the trail isn't told of the change, and is told that.
    const auto other = diagnose::explain(watcher, "system.storage.sync_failing").at("likely");
    EXPECT_EQ(other.at("causes").at(0).at("id"), "api_key_rights");
    EXPECT_EQ(other.at("missing"), json::array({"config_changed"}));
    EXPECT_EQ(other.dump().find("dc_super"), std::string::npos);

    // The console reads the same with the findings.
    const auto listed = ops::health::list(superUser);
    EXPECT_EQ(listed.at("findings").at(0).at("likely"), f.at("likely"));
}

TEST_F(DiagCommandsDb, AKeyChangeIsToldByWhatChangedNeverTheValue) {
    (void)ops::api_keys::update(superUser, keyId, {.access_key = "AKIAOTHERACCESSKEY00", .secret_access_key = kSecret, .region = "eu-central-1"});
    const auto before = trailSize();
    (void)ops::api_keys::update(superUser, keyId, {.name = "dc_key"});
    EXPECT_EQ(trailSize(), before) << "nothing about signing in changed";
    const auto records = ops::audit::list(superUser, {}, 50);
    const auto it = std::ranges::find(records.events, "api_key.update", &audit::Record::action);
    ASSERT_NE(it, records.events.end());
    EXPECT_EQ(json::parse(it->details).at("changed"), "access_key,secret_access_key,region");
    EXPECT_EQ((it->message + it->details).find(kSecret), std::string::npos);
    EXPECT_EQ((it->message + it->details).find("AKIAOTHER"), std::string::npos);
}

TEST_F(DiagCommandsDb, EachNeedsWhatItsDataNeeds) {
    const auto id = std::to_string(run(60, denied()));
    const auto op = std::to_string(exec("INSERT INTO operations (operation, target, fs_entry_id, source_path, destination_path, status, completed_at, error) "
                                        "SELECT 'copy', 'file', MIN(id), '/a', '/b', 'error', now(), 'boom' FROM fs_entry WHERE vault_id = " +
                                        std::to_string(vaultId) + " RETURNING id").one_field_ref().as<std::uint64_t>());
    health::setActiveSourceForTesting([] { return std::vector{failing()}; });
    struct Row { std::string line; bool super, watcher, owner, stranger; };
    for (const auto& row : std::vector<Row>{{"diag", true, true, false, false},
                                            {"diag summary", true, true, false, false},
                                            {"diag explain system.storage.sync_failing", true, true, false, false},
                                            {"diag around 1m", true, true, false, false},
                                            {"diag run " + id, true, false, true, false},
                                            {"diag operation " + op, true, true, true, false},
                                            {"diag logs", true, false, false, false},
                                            {"diag config", true, false, false, false}})
        for (const auto& [who, may] : {std::pair(superUser, row.super), std::pair(watcher, row.watcher), std::pair(owner, row.owner), std::pair(stranger, row.stranger)})
            for (const std::string more : {"", " --json"}) {
                const auto [code, text] = vh(row.line + more, who);
                EXPECT_EQ(code == 0, may) << row.line << more << " as " << who->name() << ": " << text;
            }
    EXPECT_EQ(ops::stats::canViewVault(watcher, vaultId), false) << "the row of `diag run` rests on it";
    // Missing and not allowed can't be told apart.
    EXPECT_EQ(vh("diag run " + id, stranger).second, std::string(vh("diag run 99999", stranger).second).replace(vh("diag run 99999", stranger).second.find("99999"), 5, id));
    EXPECT_NE(vh("diag run x", superUser).first, 0);
    EXPECT_NE(vh("diag operation x'y", superUser).first, 0);
    EXPECT_NE(vh("diag operation 00000000-0000-0000-0000-000000000000", superUser).first, 0);
    EXPECT_NE(vh("diag around yesterday", superUser).first, 0);
    EXPECT_NE(vh("diag around 1h --minutes 0", superUser).first, 0);
    EXPECT_NE(vh("diag logs --lines 2001", superUser).first, 0);
    EXPECT_NE(vh("diag frobnicate", superUser).first, 0);
}

TEST_F(DiagCommandsDb, ReadingLeavesNoEvent) {
    const auto id = std::to_string(run(60, denied()));
    const auto before = trailSize();
    for (const auto& line : std::vector<std::string>{"diag", "diag summary --json", "diag explain system.storage.sync_failing", "diag run " + id, "diag around 1m", "diag logs", "diag config"})
        EXPECT_EQ(vh(line, superUser).first, 0) << line;
    (void)ops::health::list(superUser);
    EXPECT_EQ(trailSize(), before);
}

TEST_F(DiagCommandsDb, ARunAndAnOperationSayWhy) {
    const auto id = run(60, denied());
    const auto j = diagnose::run(owner, id);
    EXPECT_EQ(j.at("vault_name"), "dc_patients");
    EXPECT_EQ(j.at("failure").at("code"), "s3.access_denied");
    EXPECT_EQ(j.at("failed_operations").at(0).at("operation"), "upload");
    const auto text = vh("diag run " + std::to_string(id), owner).second;
    for (const auto* part : {"dc_patients", "Failed operations", "s3.access_denied", "403 AccessDenied", "failure-codes#"}) EXPECT_NE(text.find(part), std::string::npos) << part << "\n" << text;

    const auto op = exec("INSERT INTO operations (operation, target, fs_entry_id, source_path, destination_path, status, completed_at, error) "
                         "SELECT 'move', 'file', MIN(id), '/a', '/b', 'error', now(), 'boom\x1b[2J' FROM fs_entry WHERE vault_id = " + std::to_string(vaultId) +
                         " RETURNING id").one_field_ref().as<std::uint64_t>();
    EXPECT_EQ(diagnose::operation(owner, std::to_string(op)).at("vault_id"), vaultId);
    const auto said = vh("diag operation " + std::to_string(op), owner).second;
    EXPECT_NE(said.find("boom"), std::string::npos) << said;
    EXPECT_EQ(said.find('\x1b'), std::string::npos) << "a message can't drive the terminal";
}

TEST_F(DiagCommandsDb, AroundATimeHasWhatHappenedThen) {
    const auto inside = run(600, denied());
    run(7200, {});
    db::query::health::ServerStart::add(now - 660, "1.46.0");
    const auto j = diagnose::around(superUser, now - 600, 5);
    ASSERT_EQ(j.at("runs").size(), 1u);
    EXPECT_EQ(j.at("runs")[0].at("id"), inside);
    EXPECT_TRUE(std::ranges::any_of(j.at("events"), [](const auto& e) { return e.at("version") == "1.46.0"; })) << j.dump(2);
    EXPECT_EQ(j.at("omitted"), json::array());
    const auto text = vh("diag around " + std::to_string(now - 600) + " --minutes 5", superUser).second;
    EXPECT_NE(text.find("run " + std::to_string(inside)), std::string::npos) << text;
    EXPECT_EQ(text.find("sync failed"), std::string::npos) << "told once, as the run: " << text;

    const auto less = diagnose::around(watcher, now - 600, 5);
    EXPECT_EQ(less.at("runs").size(), 0u);
    EXPECT_TRUE(std::ranges::contains(less.at("omitted"), json("sync_runs")));
    EXPECT_TRUE(std::ranges::contains(less.at("omitted"), json("config_changed")));
    EXPECT_TRUE(diagnose::around(superUser, 100, 5).at("events").empty()) << "a time before everything";
}

TEST_F(DiagCommandsDb, TheLogHasNoNamesAndNoSecrets) {
    const test::TempDir dir("vh-diag-logs");
    std::tm tm{};
    const auto at = static_cast<std::time_t>(now - 30);
    localtime_r(&at, &tm);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S.000", &tm);
    std::ofstream(dir.path() / "vaulthalla.log") << "[" << stamp << "] [warning] [cloud] [S3] dc_patients: dc-scans refused dc_owner with dc_key at https://s3.example.com/dc-scans/Jane.pdf\n"
                                                 << "[" << stamp << "] [error] [auth] password=" << kSecret << " of dc_owner@clinic.example from 203.0.113.9\n";
    diagnose::setLogDirectoryForTesting(dir.path());
    const auto j = diagnose::logs(superUser, now - 3600);
    const auto text = j.dump() + vh("diag logs", superUser).second;
    ASSERT_EQ(j.at("entries").size(), 2u);
    for (const auto* part : {"dc_patients", "dc-scans", "dc_owner", "dc_key", "example.com", "Jane", "203.0.113", "clinic"}) EXPECT_EQ(text.find(part), std::string::npos) << part << "\n" << text;
    EXPECT_EQ(text.find(kSecret), std::string::npos);
    EXPECT_NE(text.find("vault-1"), std::string::npos) << text;
    EXPECT_EQ(j.at("removed"), 1);
    EXPECT_EQ(diagnose::logs(superUser, now + 100).at("entries").size(), 0u);
    diagnose::setLogDirectoryForTesting(dir.path() / "nothing");
    EXPECT_EQ(diagnose::logs(superUser, {}).at("entries").size(), 0u) << "no log yet";
    diagnose::setLogDirectoryForTesting({});
}

TEST_F(DiagCommandsDb, OnlySettingsThatWereChangedAreTold) {
    auto changed = config::Config{};
    EXPECT_TRUE(ops::config::settingsNotDefault(changed).empty());
    changed.sync.event_audit_max_entries += 7;
    changed.email.reply_to = "someone@clinic.example";
    const auto settings = ops::config::settingsNotDefault(changed);
    ASSERT_EQ(settings.size(), 2u);
    for (const auto& s : settings) {
        EXPECT_EQ(s.told, s.name == "sync.event_audit_max_entries") << s.name;
        EXPECT_EQ((s.value + s.usual).find("clinic"), std::string::npos) << "an address is not told";
    }
}

TEST_F(DiagCommandsDb, WhatIsWrongComesWithACause) {
    run(60, denied());
    const auto j = diagnose::summary(superUser);
    ASSERT_EQ(j.at("findings").size(), 1u);
    EXPECT_FALSE(j.at("findings")[0].at("likely").at("causes").empty());
    EXPECT_FALSE(j.at("findings")[0].contains("explanation")) << "in explain";
    const auto text = vh("diag", superUser).second;
    EXPECT_NE(text.find("ossible: "), std::string::npos) << text;
    EXPECT_NE(text.find("Look first: "), std::string::npos) << text;
    EXPECT_NE(vh("health", superUser).second.find("vh diag explain system.storage.sync_failing"), std::string::npos);
    health::setActiveSourceForTesting([] { return std::vector<health::Active>{}; });
    EXPECT_NE(vh("diag", superUser).second.find("Nothing is wrong"), std::string::npos);
    EXPECT_NE(vh("diag explain system.storage.sync_failing", superUser).second.find("isn't there now"), std::string::npos);
    EXPECT_NE(vh("diag explain system.nothing", superUser).second.find("no health finding"), std::string::npos);
}

}
