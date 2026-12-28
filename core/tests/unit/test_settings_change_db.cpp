// vh-test-tier: db-only
// settings.change.* through the ws handlers and `vh setup change` in a terminal: what is asked, what a change would do, that
// it is saved where the Settings page and a vault's own page save it, with their confirmations, and taken back.
#include "../helpers/db_suite.hpp"
#include "../helpers/terminal.hpp"
#include "../helpers/versioned_bucket.hpp"
#include "../helpers/web_session.hpp"

#include "config/File.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "db/Transactions.hpp"
#include "ops/Pricing.hpp"
#include "ops/Recovery.hpp"
#include "ops/SettingsChange.hpp"
#include "ops/Trash.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/commands/router.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/handler/Settings.hpp"
#include "protocols/ws/handler/SettingsChange.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace vh::ops::settings_change::test_db {

using namespace vh::test::web;
using WsChange = protocols::ws::handler::SettingsChange;
namespace stepup = auth::stepup;

class SettingsChangeDb : public vh::test::db::Suite {
protected:
    AuthRuntime auth_{{.level = auth::mfa::policy::Level::Optional, .webauthn = false}};
    inline static std::filesystem::path previousConfigPath;
    UserPtr admin;
    SessionPtr web;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("settings_change")) return;
        previousConfigPath = paths::configPath;
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        paths::configPath = previousConfigPath;
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        const auto shipped = std::filesystem::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" / "config.yaml";
        // Accounts here sign in by password alone, and each test has a file of its own.
        auto text = vh::config::file::read(shipped);
        const std::string policy = "\n    policy: admins";
        ASSERT_NE(text.find(policy), std::string::npos);
        text.replace(text.find(policy), policy.size(), "\n    policy: optional");
        static int files = 0;
        paths::configPath = root / ("change-" + std::to_string(++files) + ".yaml");
        std::ofstream(paths::configPath) << text;
        vh::config::Registry::set(vh::config::configFromText(vh::config::file::read(paths::configPath)));
        db::Transactions::exec("settings change test", [](pqxx::work& txn) {
            txn.exec("DELETE FROM s3_price_budget_policy WHERE scope = 'global'");
        });
        admin = newUser("super_admin");
        web = connect();
        ASSERT_TRUE(login(admin, web).ok);
        web->stepUp().addGrant(grantFor(web, stepup::Family::Settings));
    }

    static vh::config::Config onDisk() { return vh::config::configFromText(vh::config::file::read(paths::configPath)); }

    static json with(json more, const std::string& part, const std::string& choice = {}) {
        more["part"] = part;
        if (!choice.empty()) more["choice"] = choice;
        return more;
    }
    vh::test::web::Answer review(const std::string& part, const std::string& choice, json more = json::object()) {
        return run(web, [&] { return WsChange::review(with(std::move(more), part, choice), web); });
    }
    vh::test::web::Answer save(const std::string& part, const std::string& choice, json more = json::object()) {
        return run(web, [&] { return WsChange::save(with(std::move(more), part, choice), web); });
    }
    vh::test::web::Answer undo(const json& saved, json more = json::object()) {
        more["undo"] = saved.at("undo");
        return run(web, [&] { return WsChange::undo(more, web); });
    }
    json catalog() { return run(web, [&] { return WsChange::get(json::object(), web); }).data; }
    json vaultNow(const uint32_t id, const std::string& part) {
        const auto all = catalog();  // GCC 14: a loop doesn't keep it
        for (const auto& v : all.at("vaults"))
            if (v.at("id") == id)
                for (const auto& p : v.at("parts"))
                    if (p.at("id") == part) return p;
        return nullptr;
    }

    uint32_t localVault() const {
        return ops::vaults::create(superUser, {.name = "change_" + tag(), .type = vault::model::VaultType::Local})->id;
    }
    // A file that has waited in the vault's trash for this long.
    static void waits(const uint32_t vaultId, const std::string& path, const std::string& since) {
        db::Transactions::exec("settings change test", [&](pqxx::work& txn) {
            txn.exec("INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias, object_uid, size_bytes, trashed_at, held_since) "
                     "VALUES ($1, $2, '/x', md5($2), gen_random_uuid(), 4000000, now() - $3::interval, now() - $3::interval)",
                     pqxx::params{vaultId, path, since});
        });
    }
};

TEST_F(SettingsChangeDb, AServerSettingIsReviewedSavedAndTakenBack) {
    const auto text = vh::config::file::read(paths::configPath);
    const auto would = review("idle", "hours_2");
    ASSERT_TRUE(would.ok) << would.message;
    EXPECT_EQ(would.data.at("from"), "30 minutes");
    EXPECT_EQ(would.data.at("to"), "2 hours");
    EXPECT_FALSE(would.data.at("same"));
    EXPECT_TRUE(would.data.at("gone").is_null());
    EXPECT_EQ(vh::config::file::read(paths::configPath), text) << "a review changes nothing";

    const auto saved = save("idle", "hours_2");
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    EXPECT_EQ(onDisk().services.connection_lifecycle_manager.idle_timeout_minutes, 120u);
    ASSERT_TRUE(saved.data.at("undo").is_string());
    // The first-time setup isn't started by it.
    db::Transactions::exec("settings change test", [](pqxx::work& txn) {
        EXPECT_EQ(txn.exec("SELECT count(*) FROM setup_guide WHERE status = 'started'").one_field().as<int>(), 0);
    });

    // Only whoever saved it, and once.
    const auto other = connect();
    ASSERT_TRUE(login(newUser("super_admin"), other).ok);
    other->stepUp().addGrant(grantFor(other, stepup::Family::Settings));
    EXPECT_EQ(run(other, [&] { return WsChange::undo({{"undo", saved.data.at("undo")}}, other); }).code, "not_found");
    const auto back = undo(saved.data);
    ASSERT_TRUE(back.ok) << back.message;
    EXPECT_EQ(back.data.at("to"), "30 minutes");
    EXPECT_EQ(onDisk().services.connection_lifecycle_manager.idle_timeout_minutes, 30u);
    EXPECT_EQ(undo(saved.data).code, "not_found");

    // Set already: nothing to save and nothing to take back.
    EXPECT_TRUE(review("idle", "minutes_30").data.at("same"));
    const auto same = save("idle", "minutes_30");
    ASSERT_TRUE(same.ok);
    EXPECT_TRUE(same.data.at("undo").is_null());
}

TEST_F(SettingsChangeDb, UndoLeavesALaterChangeAlone) {
    const auto first = save("previews", "gb_2");
    ASSERT_TRUE(first.ok) << first.message;
    ASSERT_TRUE(save("previews", "gb_50").ok);
    const auto late = undo(first.data);
    EXPECT_EQ(late.code, "conflict") << late.message;
    EXPECT_EQ(onDisk().caching.max_size_bytes, 50 * units::kGB);
}

// A client from before sizes counted in 1000 knows only max_size_mb and the audit log's texts; it still sets what it means.
TEST_F(SettingsChangeDb, ASizeIsSetToTheByteOrTheWayOlderClientsDo) {
    const auto set = [&](const json& patch) {
        const auto r = run(web, [&] { return protocols::ws::handler::Settings::update(patch, web); });
        EXPECT_TRUE(r.ok) << r.message;
        return r.data.value("settings", json::object());
    };
    const auto caching = set({{"caching", {{"max_size_bytes", 25'000'000'000}}}}).at("caching");
    EXPECT_EQ(caching.at("max_size_bytes"), 25'000'000'000);
    EXPECT_EQ(caching.at("max_size_mb"), 23841) << "MiB, rounded down";
    EXPECT_NE(vh::config::file::read(paths::configPath).find("  max_size: 25GB "), std::string::npos);

    (void)set({{"caching", {{"max_size_mb", 23841}}}});
    EXPECT_EQ(onDisk().caching.max_size_bytes, 25 * units::kGB) << "sent back as it came: nothing was changed";
    (void)set({{"caching", {{"max_size_mb", 1000}}}});
    EXPECT_EQ(onDisk().caching.max_size_bytes, 1000 * units::kMiB);
    (void)set({{"auditing", {{"audit_log", {{"rotate_max_size", "60MB"}}}}}});
    EXPECT_EQ(onDisk().auditing.audit_log.rotate_size_bytes, 60 * units::kMB);
    (void)set({{"auditing", {{"audit_log", {{"max_retained_logs_size_bytes", 3 * units::kGiB}}}}}});
    EXPECT_EQ(onDisk().auditing.audit_log.max_total_size_bytes, 3 * units::kGiB);
}

// Every choice the server offers can be taken, and every one of them taken back to what was set.
TEST_F(SettingsChangeDb, EveryServerSettingGoesThereAndBack) {
    for (const auto& p : parts()) {
        if (!p.server || p.id == "keys") continue;
        const auto asked = run(web, [&] { return WsChange::question({{"part", p.id}, {"origin", "https://files.example.com"}}, web); });
        ASSERT_TRUE(asked.ok) << p.id << ": " << asked.message;
        const auto question = asked.data.at("question");
        for (const auto& c : question.at("choices")) {
            if (c.at("id") == question.at("current") || c.at("unavailable") != "") continue;
            const auto what = p.id + " -> " + c.at("id").get<std::string>();
            web->stepUp().addGrant(grantFor(web, stepup::Family::DataDestroy, "trash.server.set"));
            // Letting Desktop connect from other computers asks for a new device to be trusted, as on the Settings page.
            web->stepUp().addGrant(grantFor(web, stepup::Family::DeviceTrust, "device.remote.enable"));
            const auto saved = save(p.id, c.at("id"), {{"origin", "https://files.example.com"}, {"value", "10"}, {"confirm", true}});
            ASSERT_TRUE(saved.ok) << what << ": " << saved.code << " " << saved.message;
            EXPECT_EQ(saved.data.at("from"), question.at("answer")) << what;
            if (question.at("current") == "later") {
                EXPECT_TRUE(saved.data.at("undo").is_null()) << what << ": nobody can go back to not having chosen";
                break;
            }
            ASSERT_TRUE(saved.data.at("undo").is_string()) << what;
            const auto back = undo(saved.data, {{"confirm", true}});
            ASSERT_TRUE(back.ok) << what << ": " << back.code << " " << back.message;
            EXPECT_EQ(back.data.at("to"), question.at("answer")) << what;
        }
    }
}

TEST_F(SettingsChangeDb, TheTrashSaysWhatGoesAndTakesBackOnlyWhatIsStillThere) {
    const auto own = localVault();
    const auto follows = localVault();
    ASSERT_TRUE(save("trash", "week", {{"vault_id", own}}).ok);
    waits(own, "/kept.txt", "20 hours");
    const auto everywhere = review("trash", "hours_2");
    ASSERT_TRUE(everywhere.ok) << everywhere.message;
    const auto less = everywhere.data.at("gone").get<std::string>();
    EXPECT_NE(less.find("2 hours instead of"), std::string::npos) << less;
    EXPECT_NE(less.find("No file has been in it for longer yet"), std::string::npos) << less;
    const auto name = db::Transactions::exec("settings change test", [&](pqxx::work& txn) {
        return txn.exec("SELECT name FROM vault WHERE id = $1", pqxx::params{own}).one_field().as<std::string>();
    });
    EXPECT_EQ(everywhere.data.at("effects"), json::array({"“" + name + "” has a time of its own and keeps it."}));

    // The confirmations of the trash itself: read it, then the step-up of a deletion.
    EXPECT_EQ(save("trash", "hours_2").code, "trash_keep_less");
    EXPECT_EQ(save("trash", "hours_2", {{"confirm", true}}).code, "step_up_required");
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(24));
    web->stepUp().addGrant(grantFor(web, stepup::Family::DataDestroy, "trash.server.set"));
    const auto saved = save("trash", "hours_2", {{"confirm", true}});
    ASSERT_TRUE(saved.ok) << saved.message;
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(2));
    ASSERT_TRUE(saved.data.at("undo").is_string()) << "no file was lost by it";
    ASSERT_TRUE(undo(saved.data).ok);
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(24));

    waits(follows, "/gone.txt", "20 hours");
    const auto files = review("trash", "hours_2").data.at("gone").get<std::string>();
    EXPECT_NE(files.find("1 file ("), std::string::npos) << files;
    EXPECT_NE(files.find("can't be undone"), std::string::npos) << files;
    web->stepUp().addGrant(grantFor(web, stepup::Family::DataDestroy, "trash.server.set"));
    const auto final = save("trash", "hours_2", {{"confirm", true}});
    ASSERT_TRUE(final.ok) << final.message;
    EXPECT_TRUE(final.data.at("undo").is_null()) << "nothing pretends to bring it back";
}

TEST_F(SettingsChangeDb, OneVaultGoesItsOwnWay) {
    const auto id = localVault();
    EXPECT_EQ(vaultNow(id, "trash"), json({{"id", "trash"}, {"answer", "Like the whole server: One day"}, {"own", false}}));
    EXPECT_TRUE(vaultNow(id, "conflicts").is_null()) << "nothing else writes to it";

    const auto week = save("trash", "week", {{"vault_id", id}});
    ASSERT_TRUE(week.ok) << week.message;
    EXPECT_EQ(trash::keep(admin, id).setting, 7 * 86400);
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(24));
    EXPECT_EQ(vaultNow(id, "trash").at("own"), true);
    EXPECT_EQ(undo(week.data).code, "trash_keep_less") << "less time asks, also on the way back";
    web->stepUp().addGrant(grantFor(web, stepup::Family::DataDestroy, "trash.keep.set:" + std::to_string(id)));
    ASSERT_TRUE(undo(week.data, {{"confirm", true}}).ok);
    EXPECT_EQ(trash::keep(admin, id).setting, std::nullopt);

    const auto versions = save("versions", "last_10", {{"vault_id", id}});
    ASSERT_TRUE(versions.ok) << versions.code << " " << versions.message;
    EXPECT_TRUE(recovery::status(admin, id).local_versioning.enabled);
    EXPECT_EQ(recovery::status(admin, id).local_versioning.keep_last, 10u);
    ASSERT_TRUE(undo(versions.data).ok);
    EXPECT_FALSE(recovery::status(admin, id).local_versioning.enabled);

    EXPECT_EQ(review("place", "bucket", {{"vault_id", id}}).code, "conflict") << "added on the vault's page";
    EXPECT_EQ(review("conflicts", "ask", {{"vault_id", id}}).code, "conflict");
    EXPECT_EQ(review("versions", "last_10").code, "invalid") << "which vault?";
    EXPECT_EQ(review("idle", "hours_2", {{"vault_id", id}}).code, "conflict");
    EXPECT_EQ(review("trash", "week", {{"vault_id", 999999u}}).code, "not_found");
}

TEST_F(SettingsChangeDb, WhoWinsInAConflictIsAskedWhereItCanHappen) {
    using test_support::versioned::Versioning;
    const auto encrypted = test_support::versioned::makeCloudVault(superUser, "change", Versioning::Enabled, true);
    EXPECT_TRUE(vaultNow(encrypted.id(), "conflicts").is_null()) << "an encrypted bucket is read by nobody else";
    const auto older = test_support::versioned::makeCloudVault(superUser, "change-v0", Versioning::Enabled, false);
    EXPECT_FALSE(vaultNow(older.id(), "conflicts").is_null()) << "encrypted, but its files have readable names";
    const auto key = std::dynamic_pointer_cast<vault::model::S3Vault>(encrypted.engine->vault)->firstRemote().api_key_id;
    const auto id = ops::vaults::create(superUser, {.name = "change_plain_" + tag(), .type = vault::model::VaultType::S3,
                                                    .s3 = ops::vaults::S3Spec{.api_key_id = key, .bucket = "change-plain-" + std::to_string(::getpid()),
                                                                              .encrypt_upstream = false},
                                                    .sync = {.strategy = "mirror", .conflict_policy = "auto"},
                                                    .accept_waiver = true})->id;
    const auto now = vaultNow(id, "conflicts");
    EXPECT_EQ(now, json({{"id", "conflicts"}, {"answer", "The later one"}, {"own", true}}));
    const auto saved = save("conflicts", "ask", {{"vault_id", id}});
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    EXPECT_EQ(vaultNow(id, "conflicts").at("answer"), "Asks");
    ASSERT_TRUE(undo(saved.data).ok);
    EXPECT_EQ(vaultNow(id, "conflicts"), now);
}

TEST_F(SettingsChangeDb, OthersAreRefused) {
    const auto user = connect();
    ASSERT_TRUE(login(newUser("unprivileged"), user).ok);
    const json idle{{"part", "idle"}, {"choice", "never"}};
    EXPECT_EQ(run(user, [&] { return WsChange::get(json::object(), user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return WsChange::question(idle, user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return WsChange::review(idle, user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return WsChange::save(idle, user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return WsChange::undo({{"undo", "0"}}, user); }).code, "denied");

    const auto plain = connect();
    ASSERT_TRUE(login(admin, plain).ok);
    EXPECT_EQ(run(plain, [&] { return WsChange::save(idle, plain); }).code, "step_up_required");
    EXPECT_TRUE(run(plain, [&] { return WsChange::review(idle, plain); }).ok) << "looking needs no confirmation";

    // A paired Mac confirms by itself exactly what it does in the guide.
    const auto mac = pairedDevice(admin);
    const auto on = [&](const json& what) { return run(mac.session, [&] { return WsChange::save(what, mac.session); }); };
    EXPECT_TRUE(on({{"part", "idle"}, {"choice", "minutes_15"}}).ok);
    EXPECT_EQ(on({{"part", "desktop"}, {"choice", "yes"}}).code, "step_up_required");
    EXPECT_EQ(on({{"part", "trash"}, {"choice", "week"}}).code, "step_up_required");
    mac.session->close();

    for (const auto* command : {"settings.change.get", "settings.change.question", "settings.change.review", "settings.change.save",
                                "settings.change.undo"})
        EXPECT_FALSE(protocols::ws::Router::scopedDeviceMayRun(command, "destructive")) << command;
    EXPECT_EQ(review("idle", "nonsense").code, "invalid");
    EXPECT_EQ(review("nonsense", "never").code, "invalid");
    EXPECT_EQ(save("idle", "never", {{"confirm", "yes"}}).code, "invalid");
    EXPECT_EQ(onDisk().services.connection_lifecycle_manager.idle_timeout_minutes, 15u);
}

TEST_F(SettingsChangeDb, ATerminalAsksTheSame) {
    const stepup::Scope host(stepup::Channel::Host);
    const auto terminal = [&](const std::vector<std::string>& words, const std::vector<std::string>& answers) {
        return vh::test::terminal::run(protocols::shell::commands::setup::handleChange,
                                       {.name = "setup", .positionals = words, .user = admin}, answers);
    };
    const auto minutes = [] { return onDisk().services.connection_lifecycle_manager.idle_timeout_minutes; };

    // Who can get in, when people are signed out, 2 hours, save, undo.
    const auto there = terminal({}, {"2", "3", "3", "y", "u", ""});
    ASSERT_TRUE(there.result.has_value()) << there.text;
    EXPECT_NE(there.text.find("I'd like to change who can get in › when people are signed out › …"), std::string::npos) << there.text;
    EXPECT_NE(there.text.find("30 minutes → 2 hours"), std::string::npos) << there.text;
    EXPECT_NE(there.text.find("Undone: 30 minutes again."), std::string::npos) << there.text;
    EXPECT_EQ(minutes(), 30u);

    // A word leads straight there. Enter at "Save this? [y/N]" saves nothing.
    const auto no = terminal({"logout"}, {"3", "", "b", ""});
    ASSERT_TRUE(no.result.has_value()) << no.text;
    EXPECT_EQ(minutes(), 30u);
    EXPECT_NE(no.result->stdout_text.find("Nothing was changed."), std::string::npos);
    const auto yes = terminal({"logout"}, {"3", "y", ""});
    ASSERT_TRUE(yes.result.has_value()) << yes.text;
    EXPECT_EQ(minutes(), 120u);

    // Two settings by one word, none by another, and a wrong number.
    const auto asked = terminal({}, {"price", "2", "x", "b", "xyzzy", "99", ""});
    ASSERT_TRUE(asked.result.has_value()) << asked.text;
    EXPECT_NE(asked.text.find("Which of these?"), std::string::npos) << asked.text;
    EXPECT_NE(asked.text.find("Nothing goes by “xyzzy”"), std::string::npos) << asked.text;

    // Without a terminal it prints and asks nothing.
    const auto listed = protocols::shell::commands::setup::handleChange({.name = "setup", .user = admin});
    EXPECT_EQ(listed.exit_code, 0);
    EXPECT_NE(listed.stdout_text.find("Sign out when idle"), std::string::npos);
    EXPECT_NE(protocols::shell::commands::setup::handleChange({.name = "setup", .user = newUser("unprivileged")}).exit_code, 0);
}

}
