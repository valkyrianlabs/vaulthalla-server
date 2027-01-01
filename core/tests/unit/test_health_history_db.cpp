// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// What became of health findings and what happened near a time (migration 224): health::history::record, its retention, and
// ops::health::events.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "crypto/secrets/Manager.hpp"
#include "db/query/audit/Trail.hpp"
#include "db/query/health/FindingEvent.hpp"
#include "db/query/health/FindingState.hpp"
#include "db/query/sync/Event.hpp"
#include "health/Findings.hpp"
#include "health/History.hpp"
#include "log/Registry.hpp"
#include "ops/Audit.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "ops/Health.hpp"
#include "ops/Stats.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/Email.hpp"
#include "protocols/ws/handler/Health.hpp"
#include "rbac/role/Admin.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "sync/model/Event.hpp"
#include "UsageManager.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <paths.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_health_history_db {

using json = nlohmann::json;
using Store = db::query::health::FindingEvent;
using db::query::health::ServerStart;
namespace history = health::history;

constexpr std::uint64_t kDay = 86400;
constexpr std::uint64_t kNow = 1'800'000'000;
constexpr std::uint64_t kEnd = 4'000'000'000;
const health::Key kWarning{"system.db.warning", ""};

class HealthHistoryDb : public vh::test::db::Suite {
protected:
    static void SetUpTestSuite() {
        if (!setUpDbSuite("health_history")) return;
        // Settings are saved to a private copy, never the tree's config.yaml.
        previousConfigPath = paths::configPath;
        if (std::filesystem::exists(previousConfigPath)) std::filesystem::copy_file(previousConfigPath, root / "config.yaml");
        paths::configPath = root / "config.yaml";
    }
    static void TearDownTestSuite() {
        if (skipTests) return;
        paths::configPath = previousConfigPath;
        health::setActiveSourceForTesting({});
        tearDownDbSuite();
    }

    inline static std::filesystem::path previousConfigPath;

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        db::Transactions::exec("test clear", [](pqxx::work& txn) {
            txn.exec("TRUNCATE health_finding_event, server_start, health_finding_state, sync_event CASCADE");
        });
        history::resetForTesting();
    }

    static health::Active warning(const std::string& severity = "warning") {
        return {.code = kWarning.first, .cardId = "system.db", .severity = severity, .title = "Database", .message = "2 deadlocks",
                .why = {.evidence = {health::anyOf("db.deadlocks", "Database deadlocks", 2, "deadlocks", kDay)},
                        .subjects = {{.kind = "operation", .id = "operation", .detail = "said \x01\xff nonsense", .at = kNow}}}};
    }

    static std::vector<std::string> kinds() {
        std::vector<std::string> out;
        for (const auto& e : Store::between(0, kEnd, 1000)) out.push_back(e.kind);
        std::ranges::reverse(out);
        return out;
    }

    static std::uint64_t rows() { return Store::between(0, kEnd, 100000).size(); }
};

TEST_F(HealthHistoryDb, AnOpenFindingKnowsSinceWhenAndHowOften) {
    auto since = history::record({warning()}, {}, kNow);
    EXPECT_EQ(since.at(kWarning).openedAt, kNow);
    EXPECT_EQ(since.at(kWarning).opened7d, 1u);
    since = history::record({warning()}, {}, kNow + 60);
    EXPECT_EQ(since.at(kWarning).openedAt, kNow) << "still the same occurrence";
    EXPECT_EQ(kinds(), std::vector<std::string>{"opened"});

    since = history::record({warning("error")}, {}, kNow + 120);
    EXPECT_EQ(since.at(kWarning).openedAt, kNow);
    EXPECT_TRUE(history::record({}, {}, kNow + 180).empty());
    since = history::record({warning()}, {}, kNow + 240);
    EXPECT_EQ(since.at(kWarning).openedAt, kNow + 240);
    EXPECT_EQ(since.at(kWarning).opened7d, 2u);
    EXPECT_EQ(kinds(), (std::vector<std::string>{"opened", "severity_changed", "cleared", "opened"}));
    EXPECT_EQ(history::record({warning()}, {}, kNow + 8 * kDay).at(kWarning).opened7d, 0u) << "it opened longer ago than that";

    const auto first = Store::between(kNow, kNow + 1, 10);
    ASSERT_EQ(first.size(), 1u);
    EXPECT_EQ(first.front().evidence.front().value, 2.0);
    ASSERT_EQ(first.front().subjects.size(), 1u);
    EXPECT_FALSE(first.front().subjects.front().detail) << "an operation's error can hold a path: not kept";
}

// A restarted server goes on with what was open, and says nothing while it stops.
TEST_F(HealthHistoryDb, ItOutlivesTheProcessAndRestsWhileItStops) {
    (void)history::record({warning()}, {}, kNow);
    history::setPaused(true);
    (void)history::record({}, {}, kNow + 10);
    history::resetForTesting();
    EXPECT_EQ(history::record({warning()}, {}, kNow + 20).at(kWarning).openedAt, kNow);
    EXPECT_EQ(kinds(), std::vector<std::string>{"opened"});
}

TEST_F(HealthHistoryDb, WhatOpenedWhileNothingCouldBeWrittenIsWrittenLater) {
    db::Transactions::exec("test away", [](pqxx::work& txn) { txn.exec("ALTER TABLE health_finding_event RENAME TO away"); });
    EXPECT_TRUE(history::record({warning()}, {}, kNow).empty()) << "since when: not known now";
    EXPECT_TRUE(history::record({warning()}, {}, kNow + 60).empty());
    db::Transactions::exec("test back", [](pqxx::work& txn) { txn.exec("ALTER TABLE away RENAME TO health_finding_event"); });
    EXPECT_TRUE(history::record({}, {}, kNow + 120).empty());
    const auto events = Store::between(0, kEnd, 10);
    ASSERT_EQ(events.size(), 2u);
    EXPECT_EQ(events[1].kind, "opened");
    EXPECT_EQ(events[1].at, kNow);
    EXPECT_EQ(events[0].kind, "cleared");
    EXPECT_EQ(events[0].openedAt, kNow);
}

TEST_F(HealthHistoryDb, RetentionKeepsWhatIsOpenAndBoundsWhatComesAndGoes) {
    const auto add = [](const std::string& cls, const std::string& kind, const std::uint64_t at, const int times) {
        db::Transactions::exec("test add", [&](pqxx::work& txn) {
            txn.exec("INSERT INTO health_finding_event (class, kind, severity, at, opened_at) "
                     "SELECT $1, $2, 'warning', to_timestamp($3::bigint), to_timestamp($3::bigint) FROM generate_series(1, $4::int)",
                     pqxx::params{cls, kind, static_cast<long long>(at), times});
        });
    };
    add("a.open_for_long", "opened", kNow - 200 * kDay, 1);
    add("b.over_for_long", "cleared", kNow - 200 * kDay, 3);
    add("c.flaps", "cleared", kNow - 20 * kDay, 600);
    add("d.flaps_now", "cleared", kNow - kDay, 600);
    ServerStart::add(kNow - 200 * kDay, "1.0.0");
    (void)history::record({{.code = "a.open_for_long", .severity = "warning"}}, {}, kNow);
    std::map<std::string, int> left;
    for (const auto& e : Store::between(0, kEnd, 100000)) ++left[e.cls];
    EXPECT_EQ(left, (std::map<std::string, int>{{"a.open_for_long", 1}, {"c.flaps", 500}, {"d.flaps_now", 600}}));
    EXPECT_EQ(ServerStart::between(0, kEnd, 10).size(), 1u) << "the last start stays, whenever it was";
}

// An overview of some cards says nothing about the others: neither are their findings over nor their acknowledgements.
TEST_F(HealthHistoryDb, APartialOverviewEndsNothing) {
    using db::query::health::FindingState;
    (void)history::record({warning()}, {}, static_cast<std::uint64_t>(std::time(nullptr)) - 10);
    FindingState::put({.cls = kWarning.first, .state = "acknowledged", .severity = "warning", .setByName = "admin"});
    stats::model::DashboardOverview partial;
    health::annotate(partial);
    EXPECT_EQ(FindingState::list().size(), 1u);
    EXPECT_EQ(rows(), 1u);
    partial.complete = true;
    stats::model::DashboardCardSummary card;
    card.id = "system.db";
    card.unchecked = {kWarning.first};
    partial.cards = {card};
    health::annotate(partial);
    EXPECT_EQ(FindingState::list().size(), 1u) << "its check could not run";
    EXPECT_EQ(rows(), 1u);
    partial.cards.front().unchecked.clear();
    health::annotate(partial);
    EXPECT_TRUE(FindingState::list().empty());
    EXPECT_EQ(kinds(), (std::vector<std::string>{"opened", "cleared"}));
}

TEST_F(HealthHistoryDb, TheTimelineMergesEverySourceNewestFirst) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    ServerStart::add(now - 500, "1.45.0");
    ServerStart::add(now - 400, "1.46.0");
    ServerStart::add(now - 300, "1.46.0");
    (void)history::record({warning()}, {}, now - 200);
    (void)history::record({warning("error")}, {}, now - 150);
    (void)history::record({}, {}, now - 100);
    const auto vault = ops::vaults::create(superUser, {.name = "timeline", .type = vault::model::VaultType::Local});
    const auto run = std::make_shared<sync::model::Event>();
    run->vault_id = vault->id;
    run->timestamp_begin = static_cast<std::time_t>(now - 60);
    run->status = sync::model::Event::Status::RUNNING;
    db::query::sync::Event::create(run);
    run->status = sync::model::Event::Status::ERROR;
    run->timestamp_end = static_cast<std::time_t>(now - 50);
    run->error_message = "AccessDenied";
    db::query::sync::Event::upsert(run);
    health::setActiveSourceForTesting([] { return std::vector<health::Active>{}; });
    (void)ops::health::silence(superUser, {.cls = "system.retention.warning"});
    vh::audit::record({.action = "auth.password.change", .actor_id = superUser->id, .actor = "x"}, "[auth] no configuration");
    (void)vh::audit::Trail::instance()->flushNow();

    const auto timeline = ops::health::events(superUser, {.since = now - 1000});
    std::vector<std::string> kindsSeen;
    for (const auto& e : timeline.at("events")) kindsSeen.push_back(e.at("kind"));
    EXPECT_EQ(kindsSeen, (std::vector<std::string>{"config_changed", "sync_failed", "finding_cleared", "finding_severity_changed",
                                                   "finding_opened", "server_started", "version_changed", "server_started"}));
    const auto& events = timeline.at("events");
    EXPECT_EQ(events[0].at("action"), "health.finding.silence");
    EXPECT_EQ(events[1].at("error"), "AccessDenied");
    EXPECT_EQ(events[1].at("vault_name"), "timeline");
    EXPECT_EQ(events[1].at("run_id"), ops::stats::syncRuns(superUser, vault->id, {}).at("runs").at(0).at("id"));
    EXPECT_TRUE(events[0].at("run_id").is_null());
    EXPECT_EQ(events[6].at("previous_version"), "1.45.0");
    EXPECT_TRUE(timeline.at("omitted").empty());
    EXPECT_FALSE(timeline.at("truncated").get<bool>());

    const auto two = ops::health::events(superUser, {.since = now - 1000, .until = now - 100, .limit = 2});
    ASSERT_EQ(two.at("events").size(), 2u);
    EXPECT_EQ(two.at("events")[0].at("kind"), "finding_severity_changed") << "until is not included";
    EXPECT_TRUE(two.at("truncated").get<bool>());

    // Who may see the health but not the audit trail is told what is left out.
    auto role = rbac::role::Admin::OrgAdmin();
    role.audits = {};
    const auto viewer = test::identities::detachedUser(9201, "events_viewer", std::make_shared<rbac::role::Admin>(role));
    const auto seen = ops::health::events(viewer, {.since = now - 1000});
    EXPECT_EQ(seen.at("omitted"), json::array({"config_changed"}));
    for (const auto& e : seen.at("events")) EXPECT_NE(e.at("kind"), "config_changed");
    const auto none = test::identities::detachedUser(9202, "events_none",
                                                     std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
    EXPECT_THROW((void)ops::health::events(none, {}), ops::Denied);

    EXPECT_THROW((void)ops::health::events(superUser, {.since = now, .until = now}), ops::Invalid);
    EXPECT_THROW((void)ops::health::events(superUser, {.since = now - 91 * kDay}), ops::Invalid);
    EXPECT_THROW((void)ops::health::events(superUser, {.limit = 501}), ops::Invalid);
    const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    session->user = superUser;
    EXPECT_EQ(protocols::ws::handler::Health::eventsList(json{{"limit", 1}}, session).at("events").size(), 1u);
    EXPECT_THROW((void)protocols::ws::handler::Health::eventsList(json{{"limit", "x"}}, session), ops::Invalid);
}

// The Health pages ask by themselves while they are open. Somebody's look at the trail is recorded as before.
TEST_F(HealthHistoryDb, LookingAtHealthLeavesNoEventInTheTrail) {
    const auto views = [] {
        EXPECT_TRUE(vh::audit::Trail::instance()->flushNow());
        return db::query::audit::Trail::list({.action_prefix = std::string("audit.view")}, 100).size();
    };
    const auto before = views();
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    (void)ops::health::silence(superUser, {.cls = "system.retention.warning"});
    ASSERT_TRUE(vh::audit::Trail::instance()->flushNow());
    const auto timeline = ops::health::events(superUser, {.since = now - 5});
    EXPECT_TRUE(std::ranges::any_of(timeline.at("events"), [](const auto& e) { return e.at("kind") == "config_changed"; }));
    EXPECT_EQ(views(), before);
    (void)ops::audit::list(superUser, {}, 5);
    EXPECT_EQ(views(), before + 1);
}

TEST_F(HealthHistoryDb, AChangedSettingIsToldInWords) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const auto was = config::Registry::get();
    nlohmann::json settings = was;
    settings["device_server"]["max_connections"] = was.device_server.max_connections + 1;
    settings["sharing"]["enable_anonymous"] = !was.sharing.enable_anonymous;
    (void)ops::config::saveSettings(superUser, settings);
    log::Registry::audit()->info("[ops::config] discovery -> {}", R"({"max_hops":3})");   // as older servers wrote it
    ASSERT_TRUE(vh::audit::Trail::instance()->flushNow());
    std::vector<std::string> told;
    const auto timeline = ops::health::events(superUser, {.since = now - 5});
    for (const auto& e : timeline.at("events"))
        if (e.at("kind") == "config_changed" && e.at("action") == "ops.config") told.push_back(e.at("message"));
    (void)ops::config::saveSettings(superUser, nlohmann::json(was));
    const auto who = superUser->name();
    const auto limit = was.device_server.max_connections;
    std::ranges::sort(told);
    std::vector<std::string> wanted{
        who + " changed device_server.max_connections from " + std::to_string(limit) + " to " + std::to_string(limit + 1),
        who + " changed sharing.enable_anonymous from " + (was.sharing.enable_anonymous ? "on to off" : "off to on"),
        "discovery was changed"};
    std::ranges::sort(wanted);
    EXPECT_EQ(told, wanted);
}

// Whatever section it is in and wherever it was made, in every place that tells it (ops::config, SettingsAudit.*).
TEST_F(HealthHistoryDb, AChangeInAnySectionReachesTheTimelineTheCommandLineAndTheTrail) {
    namespace stepup = auth::stepup;
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const auto was = config::Registry::get();
    nlohmann::json settings = was;
    settings["sync"]["event_audit_max_entries"] = was.sync.event_audit_max_entries + 1;
    settings["services"]["connection_lifecycle_manager"]["idle_timeout_minutes"] = 45;
    settings["vaults"]["retention_window"] = "3d";
    settings["database"]["pool_size"] = was.database.pool_size + 1;
    settings["email"]["reply_to"] = "secret-address@example.com";
    {
        const stepup::Scope host(stepup::Channel::Host);
        (void)ops::config::saveSettings(superUser, settings);
    }
    const auto plain = test::identities::detachedUser(9203, "settings_none", std::make_shared<rbac::role::Admin>(rbac::role::Admin::None()));
    settings["sync"]["event_audit_max_entries"] = 9;
    EXPECT_THROW((void)ops::config::saveSettings(plain, settings), ops::Denied);
    ASSERT_TRUE(vh::audit::Trail::instance()->flushNow());

    const auto who = superUser->name() + " changed ";   // without the log's tag, which the trail keeps
    const auto n = [](const auto value) { return std::to_string(value); };
    const std::vector<std::string> wanted{
        who + "sync.event_audit_max_entries from " + n(was.sync.event_audit_max_entries) + " to " + n(was.sync.event_audit_max_entries + 1),
        who + "services.connection_lifecycle_manager.idle_timeout_minutes from " +
            n(was.services.connection_lifecycle_manager.idle_timeout_minutes) + " to 45",
        who + "vaults.retention_window from 1d to 3d",
        who + "database.pool_size from " + n(was.database.pool_size) + " to " + n(was.database.pool_size + 1) + " (works after a restart)",
        who + "the email settings: email.reply_to (set, its value is not told) (no security recipient is notified now)"};

    const auto timeline = ops::health::events(superUser, {.since = now - 5});
    std::vector<std::string> told;
    for (const auto& e : timeline.at("events"))
        if (e.at("kind") == "config_changed") told.push_back(e.at("message"));
    for (const auto& line : wanted) EXPECT_EQ(std::ranges::count(told, line), 1) << line;
    EXPECT_EQ(timeline.dump().find("settings_none"), std::string::npos) << "what was refused changed nothing";

    if (!runtime::Deps::get().shellUsageManager) runtime::Deps::get().shellUsageManager = std::make_shared<protocols::shell::UsageManager>();
    const auto shell = std::make_shared<protocols::shell::Router>();
    protocols::shell::commands::registerHealthCommands(shell);
    const auto printed = shell->executeLine("vh health events --limit 500", superUser, nullptr);
    EXPECT_EQ(printed.exit_code, 0) << printed.stderr_text;
    for (const auto& line : wanted) EXPECT_NE(printed.stdout_text.find("changed: " + line), std::string::npos) << line;

    const auto trail = ops::audit::list(superUser, {}, 100);
    bool refused = false;
    for (const auto& r : trail.events) {
        EXPECT_EQ((r.message + r.details).find("secret-address"), std::string::npos);
        if (r.action == "ops.config" && r.outcome == "denied") {
            refused = true;
            EXPECT_EQ(r.actor, "settings_none");
            EXPECT_EQ(r.message, "[ops::config] settings_none could not change sync.event_audit_max_entries: not allowed");
        }
        if (r.message == "[ops::config] " + wanted[3]) {
            const auto details = json::parse(r.details);
            EXPECT_EQ(details.at("changed"), "database.pool_size");
            EXPECT_EQ(details.at("channel"), "host");
            EXPECT_EQ(details.at("effect"), "after_restart");
        }
        if (r.message == "[ops::config] " + wanted[0]) {
            EXPECT_EQ(json::parse(r.details).at("effect"), "now");
        }
    }
    EXPECT_TRUE(refused);
    for (const auto& line : wanted) EXPECT_EQ(std::ranges::count(trail.events, "[ops::config] " + line, &vh::audit::Record::message), 1) << line;
    (void)ops::config::saveSettings(superUser, nlohmann::json(was));
}

// They are kept sealed, not in config.yaml, and were changed without a trace.
TEST_F(HealthHistoryDb, AnEmailCredentialIsNamedWithoutItsValue) {
    auto& deps = runtime::Deps::get();
    const auto previous = std::exchange(deps.secretsManager, crypto::secrets::Manager::createForTesting({}));
    const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    session->user = superUser;
    const auto set = [&](const json& payload) { (void)protocols::ws::handler::Email::setProviderSecret(payload, session); };
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    set({{"provider", "resend"}, {"api_key", "re_first"}});
    set({{"provider", "resend"}, {"api_key", "re_first"}});   // the same again: nothing changed
    set({{"provider", "resend"}, {"api_key", "re_second"}});
    set({{"provider", "ses"}, {"access_key_id", "AKIAFIRST"}, {"secret_access_key", "sesfirst"}});
    ASSERT_TRUE(vh::audit::Trail::instance()->flushNow());
    deps.secretsManager = previous;

    std::vector<std::string> told;
    const auto timeline = ops::health::events(superUser, {.since = now - 5});
    for (const auto& e : timeline.at("events"))
        if (e.at("action") == "email.settings.change" && e.at("message").get<std::string>().contains("_key")) told.push_back(e.at("message"));
    std::ranges::reverse(told);
    const auto line = [](const std::string& what) {
        return superUser->name() + " changed the email settings: " + what + " (no security recipient is notified now)";
    };
    EXPECT_EQ(told, (std::vector<std::string>{
                        line("email.resend.api_key (set, its value is not told)"), line("email.resend.api_key (its value is not told)"),
                        line("email.ses.access_key_id (set, its value is not told), email.ses.secret_access_key (set, its value is not told)")}));
    for (const auto& r : ops::audit::list(superUser, {}, 100).events)
        for (const auto* value : {"re_first", "re_second", "AKIAFIRST", "sesfirst"})
            EXPECT_EQ((r.message + r.details).find(value), std::string::npos) << r.message;
}

TEST_F(HealthHistoryDb, TheListCarriesTheHistoryAndTheExplanation) {
    health::setActiveSourceForTesting([] { return std::vector<health::Active>{warning()}; });
    const auto answer = ops::health::list(superUser);
    const auto& f = answer.at("findings").at(0);
    EXPECT_TRUE(f.at("opened_at").is_number_unsigned());
    EXPECT_EQ(f.at("opened_count_7d"), 1);
    EXPECT_EQ(f.at("evidence")[0].at("text"), "Database deadlocks: 2 in the last 24 hours");
    EXPECT_FALSE(f.at("explanation").at("try").empty());
}

TEST_F(HealthHistoryDb, AStartIsRecordedOnce) {
    EXPECT_TRUE(history::recordServerStart("1.46.0"));
    EXPECT_TRUE(history::recordServerStart("1.46.0"));
    EXPECT_EQ(ServerStart::between(0, kEnd, 10).size(), 1u);
}

}
