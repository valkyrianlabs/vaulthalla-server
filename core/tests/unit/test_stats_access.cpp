// Who may read stats (#166) and what the stats payloads promise (#160).
//
// #166: system stats used to be gated on User::isAdmin() ("can delete admins AND remove admin vaults"), which the
// built-in `admin` role lacks, so it could not see Health. They now need admin.stats.view, and a vault's own stats
// are open to its owner (or an admin with view + view_stats on it), never to anyone else.
// #160: 24 h trends read the same rollups as 7 d (never more points), unknown amounts are null rather than fake
// zeros, counts carry numeric_value, money carries numeric_value + currency, and hrefs are console routes.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/stats/MetricSamples.hpp"
#include "db/query/stats/Snapshot.hpp"
#include "rbac/identities/User.hpp"
#include "diag/Failure.hpp"
#include "ops/Error.hpp"
#include "ops/Roles.hpp"
#include "ops/Stats.hpp"
#include "ops/Vaults.hpp"
#include "preview/cache/Maintenance.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/Stats.hpp"
#include "protocols/ws/handler/vault/Vaults.hpp"
#include "rbac/role/Admin.hpp"
#include "stats/model/CacheStats.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/StatsTrends.hpp"
#include "stats/SnapshotService.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <regex>
#include <set>
#include <string>

namespace vh::test_stats_access {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using rbac::role::Admin;

std::string statsTag() {
    static std::atomic<unsigned> n{0};
    static const auto run = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000);
    return run + "x" + std::to_string(n.fetch_add(1));
}

std::shared_ptr<protocols::ws::Session> sessionFor(const UserPtr& user) {
    auto s = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    s->user = user;
    return s;
}

// A user that exists only in memory, holding `role` (the system gate needs no DB).
UserPtr inMemoryUser(const Admin& role) {
    return test::identities::detachedUser(4343, "stats_access_" + role.name, std::make_shared<Admin>(role));
}

bool granted(const Admin& role, const std::string& qualified) {
    for (const auto& p : role.toPermissions())
        if (p.qualified_name == qualified) return p.value.value_or(false);
    ADD_FAILURE() << qualified << " is not exported";
    return false;
}

// ---------------------------------------------------------------------------------------------------------------
// The permission itself (no DB)
// ---------------------------------------------------------------------------------------------------------------

TEST(StatsPermission, IsExportedAsAdminStatsViewAtAStableBit) {
    bool found = false;
    for (const auto& p : Admin::None().toPermissions()) {
        if (p.qualified_name != "admin.stats.view") continue;
        found = true;
        // Persisted in admin_role.stats_permissions bit 0 (migration 105): never renumber.
        EXPECT_EQ(p.bit_position, 0u);
        EXPECT_FALSE(p.value.value_or(false));
        EXPECT_NE(std::ranges::find(p.flags, "--allow-stats-view"), p.flags.end());
    }
    EXPECT_TRUE(found);
    // Bit 1 is admin.stats.manage (acknowledging and silencing health findings; migration 172): super admins hold
    // both, and a role that only watches health holds only the first.
    EXPECT_EQ(Admin::SuperAdmin().stats.toBitString(), "00000011");
    EXPECT_EQ(Admin::OrgAdmin().stats.toBitString(), "00000001");
}

TEST(StatsPermission, ManageIsExportedAsAdminStatsManageAtBitOne) {
    bool found = false;
    for (const auto& p : Admin::None().toPermissions()) {
        if (p.qualified_name != "admin.stats.manage") continue;
        found = true;
        EXPECT_EQ(p.bit_position, 1u);
        EXPECT_FALSE(p.value.value_or(false));
        EXPECT_NE(std::ranges::find(p.flags, "--allow-stats-manage"), p.flags.end());
    }
    EXPECT_TRUE(found);
    EXPECT_TRUE(granted(Admin::SuperAdmin(), "admin.stats.manage"));
    for (const auto& role : {Admin::Auditor(), Admin::PlatformOperator(), Admin::OrgAdmin(), Admin::Support()})
        EXPECT_FALSE(granted(role, "admin.stats.manage")) << role.name;
}

TEST(StatsPermission, BuiltInRolesThatWatchHealthHoldIt) {
    const std::set<std::string> watchers{"admin", "auditor", "platform_operator", "super_admin"};
    for (const auto& role : {Admin::None(), Admin::Auditor(), Admin::Support(), Admin::IdentityAdmin(),
                             Admin::SecurityAdmin(), Admin::PlatformOperator(), Admin::VaultAdmin(), Admin::OrgAdmin(),
                             Admin::SuperAdmin(), Admin::KeyCustodian()}) {
        SCOPED_TRACE(role.name);
        EXPECT_EQ(granted(role, "admin.stats.view"), watchers.contains(role.name));
        EXPECT_EQ(ops::stats::canViewSystem(inMemoryUser(role)), watchers.contains(role.name));
    }
}

// The bug: the built-in admin role fails isAdmin() (it cannot delete admins), so it could not see Health. The gate
// no longer asks isAdmin(), and isAdmin() itself is unchanged (S3 policy bypass and the resolvers still use it).
TEST(StatsPermission, TheBuiltInAdminRolePassesTheGateWithoutBeingAFullAdmin) {
    const auto admin = inMemoryUser(Admin::OrgAdmin());
    EXPECT_FALSE(admin->isAdmin());
    EXPECT_TRUE(ops::stats::canViewSystem(admin));
    EXPECT_NO_THROW(ops::stats::requireSystem(admin, "system health"));

    const auto support = inMemoryUser(Admin::Support());
    EXPECT_FALSE(ops::stats::canViewSystem(support));
    EXPECT_THROW(ops::stats::requireSystem(support, "system health"), ops::Denied);
    EXPECT_THROW(ops::stats::requireSystem(nullptr, "system health"), ops::Denied);

    // Granting just the stats bit is enough; nothing else of the old gate is needed.
    auto custom = Admin::None();
    custom.stats = rbac::permission::admin::Stats::ViewOnly();
    EXPECT_TRUE(ops::stats::canViewSystem(inMemoryUser(custom)));
}

TEST(StatsPermission, WsSystemGatesRefuseWithDeniedWithoutTheBit) {
    const auto s = sessionFor(inMemoryUser(Admin::Support()));
    EXPECT_THROW((void)protocols::ws::handler::Stats::dashboardOverview(json::object(), s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::dashboardSeverity(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::systemHealth(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::systemTrends(json::object(), s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::systemPricing(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::pricingBudget(json::object(), s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::fsCache(s), ops::Denied);
    EXPECT_THROW((void)protocols::ws::handler::Stats::httpCache(s), ops::Denied);
}

// #160: a cache without a byte cap (the FS metadata cache) reports capacity/free as null, never "0 B of 0 B".
TEST(StatsPayloads, CacheCapacityIsNullWhenTheCacheHasNoCap) {
    stats::model::CacheStatsSnapshot unbounded;
    unbounded.used_bytes = 17;
    const json a = unbounded;
    EXPECT_TRUE(a.at("capacity_bytes").is_null());
    EXPECT_TRUE(a.at("free_bytes").is_null());
    EXPECT_EQ(a.at("used_bytes"), 17);

    stats::model::CacheStatsSnapshot bounded;
    bounded.used_bytes = 1024;
    bounded.capacity_bytes = 10ull << 30;
    const json b = bounded;
    EXPECT_EQ(b.at("capacity_bytes"), 10ull << 30);
    EXPECT_EQ(b.at("free_bytes"), (10ull << 30) - 1024);
}

// ---------------------------------------------------------------------------------------------------------------
// DB-backed: real users, roles and vaults
// ---------------------------------------------------------------------------------------------------------------

class StatsAccessTest : public vh::test::db::Suite {
protected:
    inline static UserPtr orgAdmin, auditor, vaultAdmin, support, alice, bob;
    inline static uint32_t aliceVault = 0, bobVault = 0;

    static UserPtr createUser(const std::string& prefix, const std::string& roleName) {
        const auto name = prefix + "_" + statsTag();
        return test::identities::createUser(name, db::query::rbac::role::Admin::get(roleName), name + "@vaulthalla.test");
    }

    static uint32_t vaultFor(const UserPtr& owner) {
        return ops::vaults::create(superUser, {.name = "sa_" + statsTag(), .type = vault::model::VaultType::Local,
                                               .owner_id = owner->id})->id;
    }

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_stats_access")) return;
        superUser = createUser("sa_super", "super_admin");
        orgAdmin = createUser("sa_admin", "admin");
        auditor = createUser("sa_auditor", "auditor");
        vaultAdmin = createUser("sa_vault_admin", "vault_admin");
        support = createUser("sa_support", "support");
        alice = createUser("sa_alice", "unprivileged");
        bob = createUser("sa_bob", "unprivileged");
        aliceVault = vaultFor(alice);
        bobVault = vaultFor(bob);
    }

    static void TearDownTestSuite() { tearDownDbSuite(); }

    static bool allowed(const std::function<void()>& fn) {
        try {
            fn();
            return true;
        } catch (const ops::Denied&) {
            return false;
        }
    }

    // Every vault-scoped stats command, by name, for one vault.
    static std::vector<std::pair<std::string, std::function<void(const std::shared_ptr<protocols::ws::Session>&)>>>
    vaultCommands(const uint32_t vaultId) {
        using H = protocols::ws::handler::Stats;
        const json p{{"vault_id", vaultId}};
        return {
            {"stats.vault.sync", [p](const auto& s) { (void)H::vaultSync(p, s); }},
            {"stats.vault.sync.runs", [p](const auto& s) { (void)H::vaultSyncRuns(p, s); }},
            {"stats.vault.activity", [p](const auto& s) { (void)H::vaultActivity(p, s); }},
            {"stats.vault.shares", [p](const auto& s) { (void)H::vaultShares(p, s); }},
            {"stats.vault.recovery", [p](const auto& s) { (void)H::vaultRecovery(p, s); }},
            {"stats.vault.operations", [p](const auto& s) { (void)H::vaultOperations(p, s); }},
            {"stats.vault.storage", [p](const auto& s) { (void)H::vaultStorage(p, s); }},
            {"stats.vault.retention", [p](const auto& s) { (void)H::vaultRetention(p, s); }},
            {"stats.vault.trends", [p](const auto& s) { (void)H::vaultTrends(p, s); }},
            {"stats.vault.security", [p](const auto& s) { (void)H::vaultSecurity(p, s); }},
            {"stats.vault.pricing", [p](const auto& s) { (void)H::vaultPricing(p, s); }},
            {"stats.pricing.budget{vault_id}", [p](const auto& s) { (void)H::pricingBudget(p, s); }},
        };
    }

    static bool systemAllowed(const UserPtr& user) {
        const auto s = sessionFor(user);
        using H = protocols::ws::handler::Stats;
        const std::vector<std::function<void()>> calls{
            [&] { (void)H::dashboardSeverity(s); },
            [&] { (void)H::systemHealth(s); },
            [&] { (void)H::systemTrends(json{{"window_hours", 24}}, s); },
            [&] { (void)H::systemRetention(s); },
            [&] { (void)H::fsCache(s); },
            [&] { (void)H::httpCache(s); },
            [&] { (void)H::pricingBudget(json::object(), s); },
        };
        std::size_t passed = 0;
        for (const auto& call : calls) passed += allowed(call) ? 1 : 0;
        EXPECT_TRUE(passed == 0 || passed == calls.size()) << user->name() << ": system stats gates disagree";
        return passed == calls.size();
    }
};

TEST_F(StatsAccessTest, TheBuiltInAdminRoleNowSeesSystemStats) {
    ASSERT_FALSE(orgAdmin->isAdmin()) << "the admin role is still not a full admin; only the stats gate moved";
    EXPECT_TRUE(systemAllowed(orgAdmin));
    EXPECT_TRUE(systemAllowed(auditor));
    EXPECT_TRUE(systemAllowed(superUser));
}

TEST_F(StatsAccessTest, RolesWithoutStatsViewAreRefusedSystemStats) {
    EXPECT_FALSE(systemAllowed(support));
    EXPECT_FALSE(systemAllowed(vaultAdmin));
    EXPECT_FALSE(systemAllowed(alice));
}

TEST_F(StatsAccessTest, APlainUserSeesTheirOwnVaultStatsAndNoOneElses) {
    const auto s = sessionFor(alice);
    for (const auto& [name, call] : vaultCommands(aliceVault)) {
        SCOPED_TRACE(name + " own vault");
        EXPECT_TRUE(allowed([&] { call(s); }));
    }
    for (const auto& [name, call] : vaultCommands(bobVault)) {
        SCOPED_TRACE(name + " someone else's vault");
        EXPECT_FALSE(allowed([&] { call(s); }));
    }
    // A vault that does not exist is refused the same way (no existence oracle).
    for (const auto& [name, call] : vaultCommands(987654)) {
        SCOPED_TRACE(name + " missing vault");
        EXPECT_FALSE(allowed([&] { call(s); }));
    }
}

TEST_F(StatsAccessTest, VaultStatsFollowTheAdminVaultPermissionsNotStatsView) {
    // vault_admin: admin.vaults.*.view + view_stats, no admin.stats.view.
    for (const auto& [name, call] : vaultCommands(bobVault)) {
        SCOPED_TRACE(name);
        EXPECT_TRUE(allowed([&] { call(sessionFor(vaultAdmin)); }));
        // support has view + view_stats on every vault scope too (Vaults::ViewOnly).
        EXPECT_TRUE(allowed([&] { call(sessionFor(support)); }));
    }
    EXPECT_TRUE(ops::stats::canViewVault(orgAdmin, aliceVault));
    EXPECT_FALSE(ops::stats::canViewVault(bob, aliceVault));
    EXPECT_FALSE(ops::stats::canViewVault(nullptr, aliceVault));
}

// Whoever may see a vault is told whether its syncs work; why is for those who may read its runs or the findings.
TEST_F(StatsAccessTest, AVaultSaysWhetherItsSyncsWorkToWhoeverMaySeeIt) {
    using Vaults = protocols::ws::handler::Vaults;
    const auto failing = vaultFor(alice);
    db::Transactions::exec("failing runs", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO sync_event (vault_id, status, timestamp_begin, timestamp_end, error_message, failure) SELECT $1, 'error', "
                 "to_timestamp(1767225600 + n), to_timestamp(1767225600 + n), 'the bucket said no', $2::jsonb FROM generate_series(0, 2) n",
                 pqxx::params{failing, diag::stored(diag::failure({.code = diag::Code::S3AccessDenied}, diag::Stage::Upload, ""))});
    });
    const auto looker = "sa_looks_" + statsTag();
    (void)ops::roles::createAdminRole(superUser, {.name = looker, .permissions = {.changes = {{"admin.vaults.user.view", true}}}}, "test");
    const auto looks = createUser("sa_looks", looker);
    ASSERT_FALSE(ops::stats::canViewVault(looks, failing));
    ASSERT_FALSE(ops::stats::canViewSystem(looks));

    const auto shown = [&](const UserPtr& user) {
        const auto got = Vaults::get(json{{"id", failing}}, sessionFor(user)).at("vault").at("sync_state");
        const auto rows = Vaults::list(sessionFor(user)).at("vaults");
        for (const auto& row : rows)
            if (row.at("id") == failing) {
                EXPECT_EQ(row.at("sync_state"), got) << user->name();
                return got;
            }
        ADD_FAILURE() << user->name() << " doesn't list it";
        return got;
    };
    const json without{{"state", "failing"}, {"since", 1767225600}, {"reason", nullptr}, {"failure", nullptr}};
    auto with = without;
    with["reason"] = "the bucket said no";
    with["failure"] = diag::failure({.code = diag::Code::S3AccessDenied}, diag::Stage::Upload, "the bucket said no");
    EXPECT_EQ(shown(looks), without);
    for (const auto& user : {superUser, orgAdmin, vaultAdmin, support}) EXPECT_EQ(shown(user), with) << user->name();
    // Somebody with only a role on the vault has it on the accessible list, not on the one of who administers vaults.
    EXPECT_THROW((void)Vaults::get(json{{"id", failing}}, sessionFor(bob)), ops::Denied);
    (void)ops::roles::assignVaultRole(superUser, {.target = {.vault_id = failing, .subject = {.type = "user", .id = bob->id}}, .role = std::string("reader")});
    EXPECT_TRUE(Vaults::list(sessionFor(bob)).at("vaults").empty());
    const auto reached = [&](const UserPtr& user) {
        const auto rows = Vaults::listAccessible(sessionFor(user)).at("vaults");
        const auto it = std::ranges::find_if(rows, [&](const json& r) { return r.at("id") == failing; });
        return it == rows.end() ? json(nullptr) : *it;
    };
    const auto of = reached(bob);
    ASSERT_TRUE(of.is_object());
    EXPECT_TRUE(of.at("browse"));
    EXPECT_EQ(of.at("sync_state"), without);
    EXPECT_EQ(reached(alice).at("sync_state"), with) << "its owner may read its runs";
}

// #160 payload shapes against a live (idle) test database.
TEST_F(StatsAccessTest, OverviewPayloadUsesConsoleRoutesNumericValuesAndNoFakeMoney) {
    const auto overview = stats::model::DashboardOverview::snapshot();
    const json payload = overview;
    ASSERT_FALSE(overview.cards.empty());

    const std::regex consoleRoute{R"(^/(health(/(runtime|filesystem|storage|activity))?|cost)(#[a-z-]+)?$)"};
    const std::regex plainCount{R"(^\d+$)"};
    const std::regex currency{R"(^[A-Z]{3}$)"};
    for (const auto& section : payload.at("sections")) EXPECT_TRUE(std::regex_match(section.at("href").get<std::string>(), consoleRoute)) << section.dump();
    for (const auto& card : payload.at("cards")) {
        SCOPED_TRACE(card.at("id").get<std::string>());
        EXPECT_TRUE(std::regex_match(card.at("href").get<std::string>(), consoleRoute)) << card.at("href");
        EXPECT_LE(card.at("series").size(), stats::model::kDashboardOverviewMaxSeriesPerCard);
        for (const auto& series : card.at("series"))
            EXPECT_LE(series.at("points").size(), stats::model::kDashboardOverviewMaxPointsPerSeries);
        for (const auto& metric : card.at("metrics")) {
            SCOPED_TRACE(metric.dump());
            const auto value = metric.at("value").get<std::string>();
            if (std::regex_match(value, plainCount)) {
                ASSERT_TRUE(metric.at("numeric_value").is_number());
                EXPECT_EQ(metric.at("numeric_value").get<double>(), std::stod(value));
            }
            const auto& unit = metric.at("unit");
            if (unit.is_string() && std::regex_match(unit.get<std::string>(), currency)) {
                // Money: a number plus its currency, or unknown with a null number. Never "0.00000000 USD".
                if (value == "unknown") EXPECT_TRUE(metric.at("numeric_value").is_null());
                else EXPECT_TRUE(metric.at("numeric_value").is_number());
                EXPECT_EQ(value.find("0.00000000"), std::string::npos);
            }
        }
        for (const auto& issue : card.at("warnings")) EXPECT_TRUE(std::regex_match(issue.at("href").get<std::string>(), consoleRoute));
    }
    for (const auto& item : payload.at("attention")) EXPECT_TRUE(std::regex_match(item.at("href").get<std::string>(), consoleRoute));
}

TEST_F(StatsAccessTest, MonthlySpendIsUnknownWithoutAMonthlyBudget) {
    // No price budget policies in this database: spend is not measured.
    const auto stats = protocols::ws::handler::Stats::pricingBudget(json::object(), sessionFor(superUser)).at("stats");
    EXPECT_TRUE(stats.at("current_monthly_spend").is_null());
    EXPECT_TRUE(stats.at("projected_monthly_spend").is_null());

    stats::model::DashboardOverviewRequest request;
    request.cards.push_back({.id = "system.pricing_budget", .variant = "tiles", .size = "2x1"});
    const json card = stats::model::DashboardOverview::snapshot(request).cards.at(0);
    for (const auto& metric : card.at("metrics")) {
        const auto key = metric.at("key").get<std::string>();
        if (key != "monthly_spend" && key != "projected_monthly") continue;
        EXPECT_EQ(metric.at("value"), "unknown") << metric.dump();
        EXPECT_EQ(metric.at("tone"), "unknown") << metric.dump();
        EXPECT_TRUE(metric.at("numeric_value").is_null()) << metric.dump();
        EXPECT_EQ(metric.at("unit"), "USD") << metric.dump();
    }
}

TEST_F(StatsAccessTest, FsCacheCapacityIsUnknownAndThePreviewCacheCapIsReported) {
    const auto fs = protocols::ws::handler::Stats::fsCache(sessionFor(superUser)).at("stats");
    EXPECT_TRUE(fs.at("capacity_bytes").is_null()) << fs.dump();
    EXPECT_TRUE(fs.at("free_bytes").is_null()) << fs.dump();

    stats::model::DashboardOverviewRequest request;
    request.cards.push_back({.id = "system.fs_cache", .variant = "tiles", .size = "2x1"});
    const json card = stats::model::DashboardOverview::snapshot(request).cards.at(0);
    for (const auto& metric : card.at("metrics")) {
        const auto key = metric.at("key").get<std::string>();
        if (key != "capacity" && key != "free" && key != "occupancy") continue;
        EXPECT_EQ(metric.at("value"), "unknown") << metric.dump();
        EXPECT_TRUE(metric.at("numeric_value").is_null()) << metric.dump();
    }

    // caching.max_size caps the preview (derived artifact) cache, reported from boot rather than only after the
    // first 15-minute eviction pass.
    preview::cache::applyConfig();
    const auto http = protocols::ws::handler::Stats::httpCache(sessionFor(superUser)).at("stats");
    EXPECT_EQ(http.at("capacity_bytes"), config::Registry::get().caching.max_size_bytes)
        << http.dump();
}

// #160: 24 h trends read the same 5-minute rollups as 7 d, so the shorter window can never return more points.
// Each rollup tier is purged after its own stats_snapshots.rollup_*_retention_days (it was 365 days for both).
TEST_F(StatsAccessTest, RollupTiersArePurgedAfterTheirConfiguredRetention) {
    const auto key = "claude_test_rollup_retention_" + statsTag();
    const std::vector<int> agesDays{3, 20, 60, 400};
    db::Transactions::exec("test rollup retention seed", [&](pqxx::work& txn) {
        for (const int resolution : {300, 3600})
            for (const int age : agesDays)
                txn.exec(R"SQL(
                    INSERT INTO stats_metric_rollup (
                        scope, metric_key, series_key, series_label, unit, snapshot_type, resolution_seconds,
                        window_start, window_end, value_last, source_sample_count)
                    VALUES ('system', $1, '', 'Retention test', 'count', 'system.test', $2,
                            CURRENT_TIMESTAMP - ($3::int * INTERVAL '1 day') - ($2::int * INTERVAL '1 second'),
                            CURRENT_TIMESTAMP - ($3::int * INTERVAL '1 day'), 1, 1)
                )SQL", pqxx::params{key, resolution, age});
    });
    const auto ages = [&](const int resolution) {
        return db::Transactions::exec("test rollup retention read", [&](pqxx::work& txn) {
            std::vector<int> out;
            for (const auto& row : txn.exec(R"SQL(
                    SELECT round(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - window_end)) / 86400)::int
                    FROM stats_metric_rollup WHERE metric_key = $1 AND resolution_seconds = $2
                    ORDER BY window_end DESC
                )SQL", pqxx::params{key, resolution}))
                out.push_back(row[0].as<int>());
            return out;
        });
    };
    ASSERT_EQ(ages(300), agesDays);
    ASSERT_EQ(ages(3600), agesDays);

    const auto previous = config::Registry::get();
    auto cfg = previous;
    cfg.stats_snapshots.rollup_5m_retention_days = 10;
    cfg.stats_snapshots.rollup_1h_retention_days = 90;
    config::Registry::set(cfg);
    stats::SnapshotService::purgeOldSnapshots();
    config::Registry::set(previous);

    EXPECT_EQ(ages(300), (std::vector<int>{3}));
    EXPECT_EQ(ages(3600), (std::vector<int>{3, 20, 60}));

    // The defaults keep 30 days of 5-minute and 365 days of hourly rollups.
    stats::SnapshotService::purgeOldSnapshots();
    EXPECT_EQ(ages(300), (std::vector<int>{3}));
    EXPECT_EQ(ages(3600), (std::vector<int>{3, 20, 60}));
}

TEST_F(StatsAccessTest, ShortTrendWindowsAreRolledUpLikeTheSevenDayWindow) {
    const auto key = "claude_test_rollup_" + statsTag();
    const auto now = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());

    // Three hours of samples ten seconds apart: what the 24 h window used to return one point for each.
    db::query::stats::SampleBatch batch;
    for (std::uint64_t t = now - 3 * 3600; t <= now; t += 10) {
        db::query::stats::MetricSample sample;
        sample.metricKey = key;
        sample.seriesLabel = "Rollup test";
        sample.unit = "count";
        sample.snapshotType = "system.test";
        sample.windowStart = t - 10;
        sample.windowEnd = t;
        sample.windowSeconds = 10;
        sample.valueAvg = static_cast<double>(t % 97);
        sample.valueLast = sample.valueAvg;
        batch.metrics.push_back(std::move(sample));
    }
    const auto raw = batch.metrics.size();
    db::query::stats::MetricSamples::insertBatch(batch);

    const auto pointsFor = [&](const std::uint32_t hours) -> std::vector<stats::model::StatsTrendPoint> {
        const auto trends = db::query::stats::Snapshot::systemTrends(hours);
        if (!trends) return {};
        for (const auto& series : trends->series)
            if (series.key == key) return series.points;
        return {};
    };
    const auto day = pointsFor(24);
    const auto week = pointsFor(168);

    ASSERT_FALSE(day.empty());
    EXPECT_LE(day.size(), week.size());
    EXPECT_LE(day.size(), 3u * 3600u / 300u + 2u) << "the 24 h window is not rolled up (" << raw << " raw samples)";
    for (std::size_t i = 1; i + 1 < day.size(); ++i) EXPECT_GE(day[i].createdAt - day[i - 1].createdAt, 300u);
    // The step under way is dated now, not at its end.
    if (day.size() > 1) { EXPECT_GE(day.back().createdAt, day[day.size() - 2].createdAt); }

    // Same data, shorter window: never the bigger payload (it was 642 KB vs 166 KB on the lab).
    EXPECT_LE(json(*db::query::stats::Snapshot::systemTrends(24)).dump().size(),
              json(*db::query::stats::Snapshot::systemTrends(168)).dump().size());
}

}
