// vh-test-tier: db-only
// setup.guide.* through the ws handlers, each caller under its own step-up scope: answers land in config.yaml and nowhere
// else, the place is kept, a new install and an upgraded one start differently, and a paired Mac may save exactly the
// guide's settings on its own session: not a weaker sign-in policy, not the open device port, and nothing beside the guide.
#include "../helpers/db_suite.hpp"
#include "../helpers/terminal.hpp"
#include "../helpers/web_session.hpp"

#include "audit/Trail.hpp"
#include "auth/mfa/Recovery.hpp"
#include "config/File.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "db/Transactions.hpp"
#include "ops/Config.hpp"
#include "ops/Pricing.hpp"
#include "ops/Recovery.hpp"
#include "ops/SetupGuide.hpp"
#include "protocols/shell/commands/router.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/handler/Settings.hpp"
#include "protocols/ws/handler/SetupGuide.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/pqxx>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace vh::ops::setup_guide::test_db {

using namespace vh::test::web;
namespace h = protocols::ws::handler;
namespace stepup = auth::stepup;

constexpr const char* kSite = "https://files.example.com";

class SetupGuideDb : public vh::test::db::Suite {
protected:
    AuthRuntime auth_{{.level = auth::mfa::policy::Level::Optional, .webauthn = false}};
    inline static std::filesystem::path previousConfigPath;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("setup_guide")) return;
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
        // Each test starts as the shipped file, on disk and in memory, but with accounts that sign in by password alone.
        const auto shipped = std::filesystem::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" / "config.yaml";
        auto text = vh::config::file::read(shipped);
        const std::string policy = "\n    policy: admins";
        ASSERT_NE(text.find(policy), std::string::npos);
        text.replace(text.find(policy), policy.size(), "\n    policy: optional");
        // A file of its own: one that changes under the server counts as edited by hand, and its settings aren't saved over.
        static int files = 0;
        paths::configPath = root / ("config-" + std::to_string(++files) + ".yaml");
        std::ofstream(paths::configPath) << text;
        vh::config::Registry::set(vh::config::configFromText(vh::config::file::read(paths::configPath)));
        db::Transactions::exec("setup guide test", [](pqxx::work& txn) {
            txn.exec("UPDATE setup_guide SET status = 'new', question = NULL, answers = '{}', updated_by = NULL");
            txn.exec("DELETE FROM s3_price_budget_policy WHERE scope = 'global'");
        });
    }

    static vh::config::Config onDisk() { return vh::config::configFromText(vh::config::file::read(paths::configPath)); }

    static vh::test::web::Answer reply(const SessionPtr& s, const std::string& q, const std::string& choice, json more = json::object()) {
        more["question"] = q;
        more["choice"] = choice;
        return run(s, [&] { return h::SetupGuide::answer(more, s); });
    }

    static SessionPtr console(const UserPtr& user) {
        auto s = connect();
        EXPECT_TRUE(login(user, s).ok);
        s->stepUp().addGrant(grantFor(s, stepup::Family::Settings));
        return s;
    }

    static json status(const SessionPtr& s) { return run(s, [&] { return h::SetupGuide::state(s); }).data; }

    static int audited(const UserPtr& user, const std::string& action) {
        EXPECT_TRUE(vh::audit::Trail::instance()->flushNow());
        return db::Transactions::exec("setup guide audit", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM audit_event WHERE actor_id = $1 AND action = $2",
                            pqxx::params{user->id, action}).one_field().as<int>();
        });
    }
};

TEST_F(SetupGuideDb, AnswersAreSavedOneByOneAndThePlaceIsKept) {
    const auto admin = newUser("super_admin");
    const auto web = console(admin);
    EXPECT_EQ(status(web).at("status"), "new");

    const auto saved = reply(web, "deleted_vaults", "week");
    ASSERT_TRUE(saved.ok) << saved.code << " " << saved.message;
    EXPECT_EQ(onDisk().vaults.retention_window, std::chrono::days(7));
    EXPECT_EQ(vh::config::Registry::get().vaults.retention_window, std::chrono::days(7));
    EXPECT_EQ(saved.data.at("guide").at("answered"), 1);
    EXPECT_EQ(status(web), json({{"status", "started"}, {"question", "deleted_vaults"}}));
    EXPECT_EQ(audited(admin, "setup.guide.change"), 1);

    // The choice that is set already: an answer, not a save.
    const auto text = vh::config::file::read(paths::configPath);
    ASSERT_TRUE(reply(web, "idle", "minutes_30").ok);
    EXPECT_EQ(vh::config::file::read(paths::configPath), text);
    EXPECT_EQ(audited(admin, "setup.guide.change"), 1);

    ASSERT_TRUE(run(web, [&] { return h::SetupGuide::update({{"status", "later"}, {"question", "links"}}, web); }).ok);
    // Another administrator goes on where the first one stopped.
    const auto other = console(newUser("super_admin"));
    EXPECT_EQ(status(other), json({{"status", "later"}, {"question", "links"}}));
    ASSERT_TRUE(run(other, [&] { return h::SetupGuide::update({{"status", "finished"}}, other); }).ok);
    ASSERT_TRUE(reply(other, "previews", "gb_2").ok);
    EXPECT_EQ(onDisk().caching.max_size_bytes, 2 * units::kGB);
    EXPECT_EQ(status(other).at("status"), "finished") << "changing an answer later doesn't start it over";
}

// The trash's own operation saves it: less than now is confirmed, and the caller's step-up is the trash's.
TEST_F(SetupGuideDb, TheTrashAsksBeforeItKeepsLess) {
    const auto admin = newUser("super_admin");
    const auto web = console(admin);
    const auto longer = reply(web, "trash", "week");
    ASSERT_TRUE(longer.ok) << longer.code << " " << longer.message;
    EXPECT_EQ(onDisk().trash.keep, std::chrono::days(7));
    EXPECT_EQ(audited(admin, "trash.server.set"), 1);
    EXPECT_EQ(longer.data.at("guide").at("steps")[0].at("questions")[0].at("current"), "week");

    const auto less = reply(web, "trash", "hours_2");
    EXPECT_EQ(less.code, "trash_keep_less");
    EXPECT_NE(less.message.find("2 hours instead of 7 days"), std::string::npos) << less.message;
    EXPECT_EQ(reply(web, "trash", "hours_2", {{"confirm", "yes"}}).code, "invalid");
    EXPECT_EQ(reply(web, "trash", "hours_2", {{"confirm", true}}).code, "step_up_required");
    EXPECT_EQ(onDisk().trash.keep, std::chrono::days(7));
    web->stepUp().addGrant(grantFor(web, stepup::Family::DataDestroy, "trash.server.set"));
    ASSERT_TRUE(reply(web, "trash", "hours_2", {{"confirm", true}}).ok);
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(2));

    // An edit by hand counts, and an answer to another question leaves it alone.
    auto text = vh::config::file::read(paths::configPath);
    const std::string was = "keep: 2h";
    ASSERT_NE(text.find(was), std::string::npos);
    const auto written = std::filesystem::last_write_time(paths::configPath);
    std::ofstream(paths::configPath) << text.replace(text.find(was), was.size(), "keep: off");
    std::filesystem::last_write_time(paths::configPath, written + std::chrono::seconds(1));
    ASSERT_TRUE(reply(web, "idle", "minutes_15").ok);
    EXPECT_EQ(onDisk().trash.keep.count(), 0);

    // A Mac answers with an approval here, also for a longer time. "Recommended" stops there before it saves anything.
    const auto mac = pairedDevice(admin);
    EXPECT_EQ(reply(mac.session, "trash", "day").code, "step_up_required");
    db::Transactions::exec("setup guide test", [](pqxx::work& txn) { txn.exec("UPDATE setup_guide SET answers = '{}'"); });
    const auto idle = vh::config::file::read(paths::configPath);
    EXPECT_EQ(run(mac.session, [&] { return h::SetupGuide::recommended(json::object(), mac.session); }).code, "step_up_required");
    EXPECT_EQ(vh::config::file::read(paths::configPath), idle);
    mac.session->close();
    ASSERT_TRUE(run(web, [&] { return h::SetupGuide::recommended(json::object(), web); }).ok);
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(24));
}

// "Go on? [y/N]": Enter is no.
TEST_F(SetupGuideDb, EnterInATerminalKeepsTheTrashAsItIs) {
    const stepup::Scope host(stepup::Channel::Host);
    const auto admin = newUser("super_admin");
    const auto terminal = [&](const std::vector<std::string>& answers) {
        return vh::test::terminal::run(protocols::shell::commands::setup::handleGuide, {.name = "setup", .user = admin}, answers);
    };
    ASSERT_EQ(questions().front().id, "trash");
    const auto kept = terminal({"1", "", "q"});
    EXPECT_NE(kept.text.find("Go on? [y/N]"), std::string::npos) << kept.text;
    ASSERT_TRUE(kept.result.has_value()) << kept.text;
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(24));
    const auto less = terminal({"1", "y", "q"});
    ASSERT_TRUE(less.result.has_value()) << less.text;
    EXPECT_EQ(onDisk().trash.keep, std::chrono::hours(2));
}

TEST_F(SetupGuideDb, WhatIsKeptOutsideTheFile) {
    const auto admin = newUser("super_admin");
    const auto web = console(admin);
    EXPECT_EQ(reply(web, "cost_warning", "on", {{"value", "0"}}).code, "invalid");
    ASSERT_TRUE(reply(web, "cost_warning", "on", {{"value", "12.50"}}).ok);
    const auto policies = pricing::listPolicies(admin, {.include_inactive = false});
    ASSERT_EQ(policies.size(), 1u);
    EXPECT_EQ(policies.front().scope, pricing::Scope::Global);
    EXPECT_EQ(policies.front().mode, storage::s3::pricing::PriceBudgetMode::Warn);
    const auto off = reply(web, "cost_warning", "off");
    ASSERT_TRUE(off.ok) << off.message;
    EXPECT_TRUE(pricing::listPolicies(admin, {.include_inactive = false}).empty());

    // A budget that is more than a warning isn't the guide's to remove or to turn into dollars.
    (void)pricing::upsertPolicy(admin, {.scope = pricing::Scope::Global, .mode = "enforce", .currency = "USD",
                                        .max_daily_cost = "2", .max_monthly_cost = "20"});
    EXPECT_EQ(reply(web, "cost_warning", "off").code, "conflict");
    ASSERT_TRUE(reply(web, "cost_warning", "on", {{"value", "25"}}).ok);
    const auto budgets = pricing::listPolicies(admin, {.include_inactive = false});
    ASSERT_EQ(budgets.size(), 1u);
    EXPECT_EQ(budgets.front().mode, storage::s3::pricing::PriceBudgetMode::Enforce);
    EXPECT_TRUE(budgets.front().max_daily_cost.has_value());
    (void)pricing::upsertPolicy(admin, {.scope = pricing::Scope::Global, .mode = "warn", .currency = "EUR", .max_monthly_cost = "50"});
    EXPECT_EQ(reply(web, "cost_warning", "on", {{"value", "50"}}).code, "conflict");
    EXPECT_EQ(pricing::listPolicies(admin, {.include_inactive = false}).front().currency, "EUR");

    // The vault a new install comes with.
    const auto versions = reply(web, "versions", "last_10");
    ASSERT_TRUE(versions.ok) << versions.message;
    const auto vault = versions.data.at("guide").at("vault_id").get<uint32_t>();
    const auto kept = recovery::status(admin, vault).local_versioning;
    EXPECT_TRUE(kept.enabled);
    EXPECT_EQ(kept.keep_last, 10u);
    ASSERT_TRUE(reply(web, "versions", "no").ok);
    EXPECT_FALSE(recovery::status(admin, vault).local_versioning.enabled);
    EXPECT_EQ(reply(web, "vault", "bucket").code, "conflict") << "the bucket is added first";
    EXPECT_TRUE(reply(web, "vault", "disk").ok);
    EXPECT_TRUE(reply(web, "keys", "later").ok);
}

TEST_F(SetupGuideDb, PasskeysTakeTheNameTheConsoleIsOpenUnder) {
    const auto web = console(newUser("super_admin"));
    EXPECT_EQ(reply(web, "passkeys", "yes").code, "conflict");
    EXPECT_EQ(reply(web, "passkeys", "yes", {{"origin", "https://192.0.2.7"}}).code, "conflict");
    ASSERT_TRUE(reply(web, "passkeys", "yes", {{"origin", kSite}}).ok);
    EXPECT_EQ(onDisk().auth.webauthn.rp_id, "files.example.com");
    EXPECT_EQ(onDisk().auth.webauthn.origins, std::vector<std::string>{kSite});
}

TEST_F(SetupGuideDb, RecommendedFillsInOnlyWhatNobodyAnswered) {
    const auto web = console(newUser("super_admin"));
    auto cfg = vh::config::Registry::get();
    cfg.auth.mfa.policy = "all";
    cfg.services.connection_lifecycle_manager.idle_timeout_minutes = 0;
    vh::config::Registry::save(cfg);
    ASSERT_TRUE(reply(web, "deleted_vaults", "minutes").ok);

    const auto done = run(web, [&] { return h::SetupGuide::recommended({{"origin", kSite}}, web); });
    ASSERT_TRUE(done.ok) << done.code << " " << done.message;
    const auto now = onDisk();
    EXPECT_EQ(now.vaults.retention_window, std::chrono::minutes(5)) << "answered: stays";
    EXPECT_EQ(now.auth.mfa.policy, "all") << "protects more: stays";
    EXPECT_EQ(now.services.connection_lifecycle_manager.idle_timeout_minutes, 30u);
    EXPECT_EQ(now.auth.webauthn.rp_id, "files.example.com");
    EXPECT_FALSE(now.device_server.remote);
    const auto& guide = done.data.at("guide");
    EXPECT_EQ(guide.at("total").get<int>() - guide.at("answered").get<int>(), 1)
        << "only the keys are left: " << guide.dump(1);
}

TEST_F(SetupGuideDb, AMacSavesTheGuidesSettingsAndNothingElse) {
    const auto admin = newUser("super_admin");
    const auto mac = pairedDevice(admin);
    ASSERT_TRUE(reply(mac.session, "second_step", "all").ok) << "stronger";
    ASSERT_TRUE(reply(mac.session, "idle", "minutes_15").ok);
    EXPECT_EQ(onDisk().auth.mfa.policy, "all");
    EXPECT_EQ(onDisk().services.connection_lifecycle_manager.idle_timeout_minutes, 15u);
    EXPECT_EQ(audited(admin, "setup.guide.change"), 2);
    EXPECT_EQ(audited(admin, "auth.stepup.grant"), 2);
    EXPECT_TRUE(mac.session->stepUp().grants().empty());

    // Weaker sign-in, passkeys either way (the client names their address) and the open port still need the usual approval.
    EXPECT_EQ(reply(mac.session, "passkeys", "yes", {{"origin", kSite}}).code, "step_up_required");
    EXPECT_TRUE(onDisk().auth.webauthn.rp_id.empty());
    EXPECT_EQ(reply(mac.session, "second_step", "optional").code, "step_up_required");
    EXPECT_EQ(reply(mac.session, "desktop", "yes").code, "step_up_required");
    auto cfg = vh::config::Registry::get();
    cfg.auth.webauthn.rp_id = "files.example.com";
    cfg.auth.webauthn.origins = {kSite};
    vh::config::Registry::save(cfg);
    EXPECT_EQ(reply(mac.session, "passkeys", "no").code, "step_up_required");
    EXPECT_EQ(onDisk().auth.mfa.policy, "all");
    EXPECT_EQ(onDisk().auth.webauthn.rp_id, "files.example.com");
    EXPECT_FALSE(onDisk().device_server.remote);

    // More time is only saved. Less takes something away for good, and with the trail also the traces of who did it.
    cfg = vh::config::Registry::get();
    cfg.auditing.trail.retention_days = std::chrono::days(365);
    vh::config::Registry::save(cfg);
    ASSERT_TRUE(reply(mac.session, "deleted_vaults", "week").ok);
    ASSERT_TRUE(reply(mac.session, "history", "years_6").ok);
    EXPECT_EQ(onDisk().vaults.retention_window, std::chrono::days(7));
    EXPECT_EQ(onDisk().auditing.trail.retention_days, std::chrono::days(2190));
    EXPECT_EQ(reply(mac.session, "deleted_vaults", "day").code, "step_up_required");
    EXPECT_EQ(reply(mac.session, "history", "year_1").code, "step_up_required");
    EXPECT_EQ(onDisk().vaults.retention_window, std::chrono::days(7));
    EXPECT_EQ(onDisk().auditing.trail.retention_days, std::chrono::days(2190));

    // The door is the guide's: the same setting through settings.update asks as before.
    const auto direct = run(mac.session, [&] {
        return h::Settings::update({{"services", {{"connection_lifecycle_manager", {{"idle_timeout_minutes", 60}}}}}}, mac.session);
    });
    EXPECT_EQ(direct.code, "step_up_required");
    // And a caller inside the daemon can't take another setting through it.
    {
        const stepup::Scope scope(mac.session);
        EXPECT_THROW((void)config::saveGuideSettings(admin, "idle", [](Config& c) { c.websocket.max_connections = 5; }),
                     std::logic_error);
    }
    mac.session->close();
}

TEST_F(SetupGuideDb, OthersAreRefused) {
    const auto user = connect();
    const auto plain = newUser("unprivileged");
    ASSERT_TRUE(login(plain, user).ok);
    EXPECT_EQ(run(user, [&] { return h::SetupGuide::get(json::object(), user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return h::SetupGuide::state(user); }).code, "denied");
    EXPECT_EQ(reply(user, "idle", "never").code, "denied");
    EXPECT_EQ(run(user, [&] { return h::SetupGuide::recommended(json::object(), user); }).code, "denied");
    EXPECT_EQ(run(user, [&] { return h::SetupGuide::update({{"status", "dismissed"}}, user); }).code, "denied");

    const auto admin = newUser("super_admin");
    auto scoped = pairedDevice(admin);
    scoped.session->close();
    scoped.peer->scope = "backup";
    scoped.session = reconnect(scoped, admin);
    EXPECT_FALSE(reply(scoped.session, "idle", "never").ok);
    // One command for many settings: the ones a scoped device is refused by name would be open to it here.
    for (const auto* command : {"setup.guide.get", "setup.guide.answer", "setup.guide.recommended", "setup.guide.update"})
        EXPECT_FALSE(protocols::ws::Router::scopedDeviceMayRun(command, "destructive")) << command;
    scoped.session->close();

    const auto web = connect();
    ASSERT_TRUE(login(admin, web).ok);
    EXPECT_EQ(reply(web, "idle", "never").code, "step_up_required") << "the console confirms as for every setting";
    EXPECT_EQ(reply(web, "nonsense", "never").code, "invalid");
    EXPECT_EQ(reply(web, "idle", "nonsense").code, "invalid");
    EXPECT_EQ(onDisk().services.connection_lifecycle_manager.idle_timeout_minutes, 30u);
}

TEST_F(SetupGuideDb, AnUpgradedServerIsOfferedItAndANewOneIsLedThrough) {
    const auto sql = vh::config::file::read(std::filesystem::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "psql" /
                                            "213_setup_guide.sql");
    db::Transactions::exec("setup guide migration", [&](pqxx::work& txn) {
        txn.exec("CREATE SCHEMA guide_test; SET LOCAL search_path TO guide_test; CREATE TABLE users (id INTEGER PRIMARY KEY)");
        txn.exec(sql);
        EXPECT_EQ(txn.exec("SELECT status FROM setup_guide").one_field().as<std::string>(), "new");
        txn.exec("DROP TABLE setup_guide; INSERT INTO users VALUES (1)");
        txn.exec(sql);
        txn.exec(sql);   // applied twice: nothing changes
        EXPECT_EQ(txn.exec("SELECT status FROM setup_guide").one_field().as<std::string>(), "offered");
        txn.exec("DROP SCHEMA guide_test CASCADE");
    });
}

}
