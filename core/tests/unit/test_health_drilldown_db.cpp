// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// From a health finding to its records (capability health.drilldown): a vault's sync runs, the row ids of failed operations, the
// trend operations_failed, and the lowest, average and highest of a trend's point. Times are given, never waited for.

#include "../helpers/db_suite.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/parity.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/stats/MetricSamples.hpp"
#include "db/query/stats/OperationStats.hpp"
#include "db/query/stats/Snapshot.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/query/vault/Vault.hpp"
#include "ops/Error.hpp"
#include "ops/Stats.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/Stats.hpp"
#include "rbac/role/Admin.hpp"
#include "stats/SnapshotService.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/OperationStats.hpp"
#include "stats/model/StatsTrends.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace vh::test_health_drilldown_db {

using json = nlohmann::json;
using db::query::stats::MetricSamples;
using db::query::stats::SampleBatch;
using db::query::stats::Snapshot;

constexpr std::uint64_t kStart = 1'800'000'000;

class HealthDrilldownDb : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<rbac::identities::User> owner, stranger, watcher;
    inline static std::uint32_t vaultId = 0, otherVault = 0;

    static std::shared_ptr<rbac::identities::User> user(const std::string& name, const std::string& role) {
        return test::identities::createUser(name, db::query::rbac::role::Admin::get(role), name + "@vaulthalla.test");
    }

    static void SetUpTestSuite() {
        if (!setUpDbSuite("health_drilldown")) return;
        superUser = user("hd_super", "super_admin");
        owner = user("hd_owner", "unprivileged");
        stranger = user("hd_stranger", "unprivileged");
        watcher = user("hd_auditor", "auditor");
        for (auto* id : {&vaultId, &otherVault})
            *id = ops::vaults::create(superUser, {.name = id == &vaultId ? "hd_one" : "hd_two", .type = vault::model::VaultType::Local,
                                                  .owner_id = owner->id})->id;
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        exec("TRUNCATE sync_event, operations, stats_metric_sample, stats_metric_rollup CASCADE");
    }

    static void exec(const std::string& sql) {
        db::Transactions::exec("test sql", [&](pqxx::work& txn) { txn.exec(sql); });
    }

    // A run that started `after` seconds from kStart; lasting nothing: it has no end.
    static std::uint64_t run(const std::uint32_t vault, const std::uint64_t after, const std::optional<int> lasting,
                             const std::string& status = "success", const std::string& more = "", const std::string& values = "") {
        return db::Transactions::exec("test run", [&](pqxx::work& txn) {
            const auto at = "to_timestamp(" + std::to_string(kStart + after) + ")";
            return txn.exec("INSERT INTO sync_event (vault_id, timestamp_begin, timestamp_end, status" + more + ") VALUES (" +
                            std::to_string(vault) + ", " + at + ", " +
                            (lasting ? "to_timestamp(" + std::to_string(kStart + after + static_cast<std::uint64_t>(*lasting)) + ")"
                                     : std::string("NULL")) + ", '" + status + "'" + values + ") RETURNING id")
                .one_field_ref().as<std::uint64_t>();
        });
    }

    static std::uint64_t operation(const std::uint32_t vault, const std::uint64_t at, const std::string& status = "error") {
        return db::Transactions::exec("test operation", [&](pqxx::work& txn) {
            return txn.exec("INSERT INTO operations (operation, target, fs_entry_id, source_path, destination_path, status, completed_at, "
                            "error) SELECT 'copy', 'file', MIN(id), '/a', '/b', $2, to_timestamp($3::bigint), 'boom' "
                            "FROM fs_entry WHERE vault_id = $1 RETURNING id",
                            pqxx::params{vault, status, static_cast<long long>(at)}).one_field_ref().as<std::uint64_t>();
        });
    }

    static json page(const ops::stats::SyncRunsRequest& request) { return ops::stats::syncRuns(owner, vaultId, request); }

    static std::vector<std::uint64_t> ids(const json& answer) {
        std::vector<std::uint64_t> out;
        for (const auto& r : answer.at("runs")) out.push_back(r.at("id").get<std::uint64_t>());
        return out;
    }

    static std::vector<stats::model::StatsTrendPoint> points(const std::string& key, const std::optional<std::uint32_t> vault = {},
                                                             const std::uint32_t hours = 24) {
        const auto trends = vault ? Snapshot::vaultTrends(*vault, hours) : Snapshot::systemTrends(hours);
        for (const auto& s : trends->series)
            if (s.key == key) return s.points;
        return {};
    }

    static void record(const std::optional<std::uint32_t> vault, const std::uint64_t until, const std::uint32_t interval = 60) {
        SampleBatch batch;
        stats::SnapshotService::addFailedOperations(batch, vault, until, interval);
        MetricSamples::insertBatch(batch);
    }
};

TEST_F(HealthDrilldownDb, ARunSaysWhenHowLongAndHowItEnded) {
    run(vaultId, 0, 42, "error",
        ", trigger, retry_attempt, num_ops_total, num_failed_ops, num_conflicts, bytes_up, bytes_down, error_code, error_message, stall_reason",
        ", 'manual', 2, 7, 3, 1, 5000000000, 11, 'AccessDenied', 'not allowed', ''");
    run(vaultId, 100, std::nullopt, "running");
    const auto runs = page({}).at("runs");
    ASSERT_EQ(runs.size(), 2u);
    EXPECT_EQ(runs[0].at("status"), "running");
    EXPECT_TRUE(runs[0].at("ended_at").is_null());
    EXPECT_TRUE(runs[0].at("duration_seconds").is_null()) << "never a guess";
    const auto& failed = runs[1];
    EXPECT_EQ(failed.at("started_at"), kStart);
    EXPECT_EQ(failed.at("ended_at"), kStart + 42);
    EXPECT_EQ(failed.at("duration_seconds"), 42);
    EXPECT_EQ(failed.at("trigger"), "manual");
    EXPECT_EQ(failed.at("retry_attempt"), 2);
    EXPECT_EQ(failed.at("num_ops_total"), 7);
    EXPECT_EQ(failed.at("num_failed_ops"), 3);
    EXPECT_EQ(failed.at("num_conflicts"), 1);
    EXPECT_EQ(failed.at("bytes_up"), 5'000'000'000ull);
    EXPECT_EQ(failed.at("error_code"), "AccessDenied");
    EXPECT_EQ(failed.at("error_message"), "not allowed");
    EXPECT_TRUE(failed.at("stall_reason").is_null()) << "'' of an older server is no reason";
}

TEST_F(HealthDrilldownDb, PagesAreBoundedAndMissNothing) {
    std::vector<std::uint64_t> newestFirst;
    for (std::uint64_t i = 0; i < 5; ++i) {
        newestFirst.insert(newestFirst.begin(), run(vaultId, i * 100, 1));
        run(otherVault, i * 100, 1);
    }
    std::vector<std::uint64_t> seen;
    std::optional<std::uint64_t> before;
    for (int turn = 0; turn < 3; ++turn) {
        const auto answer = page({.limit = 2, .beforeId = before});
        for (const auto id : ids(answer)) seen.push_back(id);
        const auto& next = answer.at("next_before");
        EXPECT_EQ(next.is_null(), turn == 2);
        if (!next.is_null()) before = next.get<std::uint64_t>();
    }
    EXPECT_EQ(seen, newestFirst);
    EXPECT_TRUE(page({.limit = 5}).at("next_before").is_null()) << "exactly as many as there are";

    EXPECT_EQ(ids(page({.since = kStart + 100, .until = kStart + 300})),
              (std::vector<std::uint64_t>{newestFirst[2], newestFirst[3]})) << "since counts, until doesn't";
    EXPECT_THROW((void)page({.limit = 0}), ops::Invalid);
    EXPECT_THROW((void)page({.limit = ops::stats::kMaxSyncRuns + 1}), ops::Invalid);
    EXPECT_THROW((void)page({.since = 5, .until = 5}), ops::Invalid);
    EXPECT_THROW((void)page({.beforeId = 0}), ops::Invalid);
    EXPECT_THROW((void)page({.until = ~0ull}), ops::Invalid);
}

TEST_F(HealthDrilldownDb, RunsAreForWhoSeesTheVaultsSyncHealth) {
    using Handler = protocols::ws::handler::Stats;
    run(vaultId, 0, 1);
    const json payload{{"vault_id", vaultId}, {"limit", 10}, {"since", nullptr}};
    for (const auto& who : {owner, stranger, watcher, superUser}) {
        const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->user = who;
        if (ops::stats::canViewVault(who, vaultId)) {
            EXPECT_NO_THROW((void)Handler::vaultSync(payload, session));
            EXPECT_EQ(Handler::vaultSyncRuns(payload, session).at("stats").at("runs").size(), 1u);
        } else {
            EXPECT_THROW((void)Handler::vaultSync(payload, session), ops::Denied);
            EXPECT_THROW((void)Handler::vaultSyncRuns(payload, session), ops::Denied);
        }
    }
    EXPECT_FALSE(ops::stats::canViewVault(stranger, vaultId));
    const auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    session->user = owner;
    EXPECT_THROW((void)Handler::vaultSyncRuns({{"vault_id", vaultId}, {"limit", -1}}, session), ops::Invalid);
}

TEST_F(HealthDrilldownDb, TheCommandLineReadsTheSame) {
    const auto router = test::parity::shellRouter();
    protocols::shell::commands::vault::registerCommands(router);
    const auto old = run(vaultId, 0, 42, "error", ", error_code, error_message", ", 'AccessDenied', 'not allowed'");
    const auto last = run(vaultId, 100, 1);
    const auto line = "vault sync runs " + std::to_string(vaultId);

    const auto [code, text] = test::parity::cli(*router, line + " --limit 1", owner);
    EXPECT_EQ(code, 0) << text;
    EXPECT_NE(text.find("--before " + std::to_string(last)), std::string::npos) << text;
    EXPECT_EQ(text.find("AccessDenied"), std::string::npos) << text;
    const auto [next, older] = test::parity::cli(*router, line + " --before " + std::to_string(last), owner);
    EXPECT_EQ(next, 0) << older;
    EXPECT_NE(older.find("AccessDenied: not allowed"), std::string::npos) << older;
    const auto [ok, out] = test::parity::cli(*router, line + " --since 2027-01-15 --json", owner);
    ASSERT_EQ(ok, 0) << out;
    EXPECT_EQ(ids(json::parse(out)), (std::vector<std::uint64_t>{last, old}));
    EXPECT_NE(test::parity::cli(*router, line, stranger).first, 0);

    // Killed right after its start: nobody saw it end, so it has no length. And the bucket is told.
    exec("TRUNCATE sync_event CASCADE");
    exec("WITH k AS (INSERT INTO api_keys (user_id, name, provider, region, endpoint, access_key, encrypted_secret_access_key, iv) "
         "VALUES (" + std::to_string(superUser->id) + ", 'hd', 'AWS', 'us-east-1', '', 'hd', '\\x00', '\\x00') RETURNING id) "
         "INSERT INTO vault_remote (vault_id, api_key_id, bucket, name) SELECT " + std::to_string(vaultId) +
         ", id, 'hd-bucket', 'nearby' FROM k");
    run(vaultId, 200, 0, "cancelled", ", stall_reason, remote_id",
        ", '" + std::string(db::query::sync::Event::kServerStopped) + "', (SELECT id FROM vault_remote WHERE name = 'nearby')");
    const auto cut = test::parity::cli(*router, line, owner).second;
    EXPECT_EQ(cut.find("0s"), std::string::npos) << cut;
    EXPECT_NE(cut.find("hd-bucket"), std::string::npos) << cut;
    EXPECT_EQ(cut.find("nearby"), std::string::npos) << "the bucket, not what the vault calls it: " << cut;
    EXPECT_TRUE(page({}).at("runs").at(0).at("duration_seconds").is_null());
    exec("TRUNCATE sync_event CASCADE");
    exec("DELETE FROM vault_remote WHERE name = 'nearby'");
    EXPECT_NE(test::parity::cli(*router, line + " --since yesterday", owner).first, 0);
}

TEST_F(HealthDrilldownDb, AFailedOperationHasItsRowsId) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const auto id = std::to_string(operation(vaultId, now - 60));
    for (const auto& stats : {db::query::stats::OperationStats::snapshot(),
                              db::query::stats::OperationStats::snapshotForVault(vaultId)}) {
        ASSERT_EQ(stats->recentOperationErrors.size(), 1u);
        EXPECT_EQ(stats->recentOperationErrors.front().source, "operation");
        EXPECT_EQ(stats->recentOperationErrors.front().id, id);
    }
}

// However many were cancelled since, the finding names the failures it counts: the newest eight of the last day.
TEST_F(HealthDrilldownDb, TheFindingNamesFailuresOnlyNewestFirst) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    operation(vaultId, now - 2 * 86400);
    std::vector<std::string> newestFirst;
    for (std::uint64_t i = 0; i < 9; ++i) newestFirst.insert(newestFirst.begin(), std::to_string(operation(vaultId, now - 3600 + i)));
    for (std::uint64_t i = 0; i < 9; ++i) operation(vaultId, now - 60 + i, "cancelled");
    newestFirst.resize(8);

    const auto stats = db::query::stats::OperationStats::snapshot();
    EXPECT_EQ(stats->failedOperations24h, 9u);
    for (const auto& e : stats->recentOperationErrors) EXPECT_EQ(e.status, "cancelled") << "the list itself stays as it was";
    stats::model::DashboardCardSummary card;
    stats::model::addOperationFindings(card, *stats);
    ASSERT_EQ(card.warnings.size(), 1u);
    std::vector<std::string> named;
    for (const auto& s : card.warnings.front().why.subjects) named.push_back(s.recordId.value_or(""));
    EXPECT_EQ(named, newestFirst);
}

// A run says which bucket it worked with, also after the remote got another one or went.
TEST_F(HealthDrilldownDb, ARunKeepsTheBucketItWorkedWith) {
    using db::query::vault::Remote;
    const auto key = db::Transactions::exec("test key", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO api_keys (user_id, name, provider, region, endpoint, access_key, encrypted_secret_access_key, iv) "
                        "VALUES ($1, 'hd-move', 'AWS', 'us-east-1', '', 'hd-move', '\\x00', '\\x00') RETURNING id",
                        pqxx::params{superUser->id}).one_field_ref().as<std::uint32_t>();
    });
    const auto remote = db::Transactions::exec("test remote", [&](pqxx::work& txn) {
        return Remote::insert(txn, vaultId, {.id = 0, .api_key_id = key, .bucket = "first", .storage_tier_id = {}, .name = "s3"});
    });
    const auto buckets = [&] {
        std::vector<json> out;
        const auto answer = page({});   // GCC 14: a loop doesn't keep it
        for (const auto& r : answer.at("runs")) out.push_back(r.at("bucket"));
        return out;
    };
    const auto recorded = [&](const std::uint64_t after) {
        const auto event = std::make_shared<sync::model::Event>();
        event->vault_id = vaultId;
        event->remote_id = remote.id;
        event->run_uuid = db::Transactions::exec("uuid", [](pqxx::work& txn) { return txn.exec("SELECT gen_random_uuid()").one_field_ref().as<std::string>(); });
        event->timestamp_begin = static_cast<std::time_t>(kStart + after);
        db::query::sync::Event::create(event);
    };
    run(vaultId, 0, 1, "success", ", remote_id", ", " + std::to_string(remote.id));   // as an older server left it
    recorded(100);
    EXPECT_EQ(buckets(), (std::vector<json>{"first", "first"}));
    EXPECT_EQ(page({}).at("runs").at(0).at("remote_name"), "s3");

    db::Transactions::exec("another bucket", [&](pqxx::work& txn) { Remote::update(txn, remote, key, "second", std::nullopt); });
    recorded(200);
    EXPECT_EQ(buckets(), (std::vector<json>{"second", "first", "first"}));
    db::Transactions::exec("remote goes", [&](pqxx::work& txn) { Remote::remove(txn, remote); });
    run(vaultId, 300, 1);
    EXPECT_EQ(buckets(), (std::vector<json>{nullptr, "second", "first", "first"})) << "nobody guesses one";
    EXPECT_TRUE(page({}).at("runs").at(1).at("remote_name").is_null());
}

// Vault names are unique per owner only.
TEST_F(HealthDrilldownDb, TwoVaultsOfOneNameAreToldApartByTheirOwners) {
    const auto create = [](const std::shared_ptr<rbac::identities::User>& whose) {
        return ops::vaults::create(superUser, {.name = "hd_same", .type = vault::model::VaultType::Local, .owner_id = whose->id})->id;
    };
    const auto theirs = create(owner);
    EXPECT_EQ(db::query::vault::Vault::names().at(theirs), "hd_same");
    const auto others = create(stranger);
    const auto names = db::query::vault::Vault::names();
    EXPECT_EQ(names.at(theirs), "hd_same (hd_owner's)");
    EXPECT_EQ(names.at(others), "hd_same (hd_stranger's)");
    EXPECT_EQ(names.at(vaultId), "hd_one");

    exec("INSERT INTO operations (operation, target, fs_entry_id, source_path, destination_path, status, created_at) "
         "SELECT 'move', 'file', MIN(id), '/a', '/b', 'pending', CURRENT_TIMESTAMP - INTERVAL '20 minutes' FROM fs_entry WHERE vault_id = " +
         std::to_string(others));
    stats::model::DashboardCardSummary card;
    stats::model::fillOperationsCard(card, *db::query::stats::OperationStats::snapshot(), names);
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_EQ(card.errors.front().why.subjects.at(0).detail, "in vault \"hd_same (hd_stranger's)\"");
}

// "1 upload stalled" helps nobody: which one, since when, and how far it came.
TEST_F(HealthDrilldownDb, TheStalledFindingSaysWhichUploadItIs) {
    const auto upload = db::Transactions::exec("test stalled upload", [&](pqxx::work& txn) {
        const auto link = txn.exec("INSERT INTO share_link (token_lookup_id, token_hash, created_by, vault_id, root_entry_id, root_path, "
                                   "  target_type, link_type, access_mode, allowed_ops) SELECT gen_random_uuid(), '\\x00', $1, $2, MIN(id), '/', "
                                   "  'directory', 'upload', 'public', 2 FROM fs_entry WHERE vault_id = $2 RETURNING id",
                                   pqxx::params{superUser->id, vaultId}).one_field_ref().as<std::string>();
        const auto session = txn.exec("INSERT INTO share_session (share_id, session_token_lookup_id, session_token_hash, expires_at) "
                                      "VALUES ($1, gen_random_uuid(), '\\x00', CURRENT_TIMESTAMP + INTERVAL '1 day') RETURNING id",
                                      pqxx::params{link}).one_field_ref().as<std::string>();
        return txn.exec("INSERT INTO share_upload (share_id, share_session_id, target_parent_entry_id, target_path, original_filename, "
                        "  resolved_filename, expected_size_bytes, received_size_bytes, status, started_at) SELECT $1, $2, MIN(id), "
                        "  '/private/taxes.pdf', 'taxes.pdf', 'taxes.pdf', 4000, 1000, 'receiving', CURRENT_TIMESTAMP - INTERVAL '20 minutes' "
                        "FROM fs_entry WHERE vault_id = $3 RETURNING id",
                        pqxx::params{link, session, vaultId}).one_field_ref().as<std::string>();
    });
    const auto stats = db::query::stats::OperationStats::snapshot();
    ASSERT_EQ(stats->stalledShareUploads, 1u);
    stats::model::DashboardCardSummary card;
    stats::model::addOperationFindings(card, *stats);
    ASSERT_EQ(card.errors.size(), 1u);
    EXPECT_EQ(card.errors.front().message, "1 operation or upload has not moved for more than 15m.");
    ASSERT_EQ(card.errors.front().why.subjects.size(), 1u);
    const auto& subject = card.errors.front().why.subjects.front();
    EXPECT_EQ(subject.id, "share_upload");
    EXPECT_EQ(subject.recordId, upload);
    EXPECT_EQ(subject.name, "upload");
    EXPECT_EQ(subject.reason, "stalled");
    EXPECT_EQ(subject.detail, "in vault \"hd_one\", 1 kB of 4 kB arrived");
    ASSERT_TRUE(subject.at);
    EXPECT_NEAR(static_cast<double>(*subject.at), static_cast<double>(std::time(nullptr)) - 1200, 5);
    EXPECT_EQ(json(card.errors.front().why.subjects).dump().find("taxes"), std::string::npos);
    exec("DELETE FROM share_link");
}

// Every failure is in exactly one sample, whatever the distance of the samples, and a point has the sum of its time.
TEST_F(HealthDrilldownDb, FailedOperationsAreCountedOnce) {
    const auto hour = static_cast<std::uint64_t>(std::time(nullptr)) / 3600 * 3600;
    const auto t = hour - 7200;   // the samples below are all in one rollup of 5 minutes
    operation(vaultId, t + 9);              // before the first sample's minute
    operation(vaultId, t + 70);
    operation(vaultId, t + 130);            // the very second a sample ends: in the next
    operation(otherVault, t + 131);
    operation(vaultId, t + 140, "cancelled");
    record(std::nullopt, t + 70);
    EXPECT_EQ(MetricSamples::lastWindowEnd("operations_failed", std::nullopt), t + 70);
    record(std::nullopt, t + 130);
    record(std::nullopt, t + 250);          // a late one: after a restart, say
    record(std::nullopt, t + 250);          // nothing new

    const auto system = points("operations_failed");
    ASSERT_EQ(system.size(), 1u);
    EXPECT_DOUBLE_EQ(system.front().value, 3.0);
    EXPECT_FALSE(system.front().min || system.front().avg || system.front().max) << "a total has no band";

    EXPECT_FALSE(MetricSamples::lastWindowEnd("operations_failed", vaultId));
    record(vaultId, t + 250, 300);
    const auto one = points("operations_failed", vaultId);
    ASSERT_EQ(one.size(), 2u) << "its five minutes began before the failures' five";
    EXPECT_DOUBLE_EQ(one.front().value, 0.0);
    EXPECT_DOUBLE_EQ(one.back().value, 3.0);
    EXPECT_TRUE(points("operations_failed", otherVault).empty());
}

// The sample that counts a failure may come minutes later, a vault's an hour: the failure stands where it happened all the same.
TEST_F(HealthDrilldownDb, AFailureStandsInTheFiveMinutesItHappenedIn) {
    const auto noon = static_cast<std::uint64_t>(std::time(nullptr)) / 3600 * 3600 - 7200;
    record(std::nullopt, noon - 40);
    operation(vaultId, noon - 19);
    record(std::nullopt, noon + 20);
    operation(vaultId, noon + 299);
    record(std::nullopt, noon + 300);   // ends with the five minutes
    const auto bars = [&](const std::optional<std::uint32_t> vault) {
        std::vector<double> out;
        for (const auto& p : points("operations_failed", vault)) out.push_back(p.value);
        return out;
    };
    EXPECT_EQ(bars(std::nullopt), (std::vector<double>{1, 1}));

    record(vaultId, noon - 3600);
    record(vaultId, noon + 300, 3600);
    auto hourly = bars(vaultId);
    ASSERT_GE(hourly.size(), 14u) << "an hour and five minutes, in fives";
    hourly.erase(hourly.begin(), hourly.end() - 3);
    EXPECT_EQ(hourly, (std::vector<double>{0, 1, 1}));
    double inAll = 0;
    for (const auto& p : points("operations_failed", vaultId, 720)) inAll += p.value;
    EXPECT_DOUBLE_EQ(inAll, 2.0) << "the hourly rollups have them too";
}

TEST_F(HealthDrilldownDb, AfterALongPauseOldFailuresAreNotToldAsNew) {
    const auto hour = static_cast<std::uint64_t>(std::time(nullptr)) / 3600 * 3600;
    record(std::nullopt, hour - 20 * 3600);
    operation(vaultId, hour - 10 * 3600);
    operation(vaultId, hour - 1800);
    record(std::nullopt, hour);
    const auto all = points("operations_failed");
    ASSERT_GE(all.size(), 2u);
    EXPECT_DOUBLE_EQ(all.front().value, 0.0) << "no failures is a zero, not a gap";
    double counted = 0;
    for (const auto& p : all) counted += p.value;
    EXPECT_DOUBLE_EQ(counted, 1.0);
}

TEST_F(HealthDrilldownDb, ATrendPointHasItsLowestAverageAndHighest) {
    const auto t = static_cast<std::uint64_t>(std::time(nullptr)) / 3600 * 3600 - 7200;
    for (const std::optional<std::uint32_t> vault : {std::optional<std::uint32_t>{}, std::optional(vaultId)}) {
        SampleBatch batch;
        std::uint64_t at = t;
        for (const double value : {4.0, 1.0, 10.0, 5.0}) {
            at += 60;
            batch.metrics.push_back({.scope = vault ? "vault" : "system", .vaultId = vault, .metricKey = "hd_gauge", .seriesKey = "",
                                     .seriesLabel = "Gauge", .unit = "count", .snapshotType = "system.test", .windowStart = at - 60,
                                     .windowEnd = at, .windowSeconds = 60, .sampleCount = 1, .valueMin = value, .valueAvg = value,
                                     .valueMax = value, .valueLast = value, .deltaValue = std::nullopt, .ratePerSecond = std::nullopt,
                                     .tags = json::object()});
        }
        MetricSamples::insertBatch(batch);
        for (const std::uint32_t hours : {24u, 720u}) {   // both tiers of rollups
            const auto found = points("hd_gauge", vault, hours);
            ASSERT_EQ(found.size(), 1u);
            EXPECT_DOUBLE_EQ(found.front().value, 5.0) << "the last one, as before";
            EXPECT_DOUBLE_EQ(found.front().min.value_or(-1), 1.0);
            EXPECT_DOUBLE_EQ(found.front().avg.value_or(-1), 5.0);
            EXPECT_DOUBLE_EQ(found.front().max.value_or(-1), 10.0);
        }
    }
}

// The step that is under way ends later than now; its point doesn't.
TEST_F(HealthDrilldownDb, NoTrendPointIsInTheFuture) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    for (const std::optional<std::uint32_t> vault : {std::optional<std::uint32_t>{}, std::optional(vaultId)}) {
        // As the rollups of 5 minutes and of an hour are while they run.
        db::Transactions::exec("test rollups", [&](pqxx::work& txn) {
            for (const long long step : {300, 3600})
                for (const long long end : {static_cast<long long>(now) - 4000, static_cast<long long>(now) + step / 2})
                    txn.exec("INSERT INTO stats_metric_rollup (scope, vault_id, metric_key, series_key, series_label, unit, snapshot_type, "
                             "resolution_seconds, window_start, window_end, value_last, source_sample_count) VALUES ($1, $2, 'hd_now', '', 'Now', 'count', "
                             "'system.test', $3, to_timestamp($4::bigint), to_timestamp($5::bigint), 1, 1)",
                             pqxx::params{vault ? "vault" : "system", vault, step, end - step, end});
        });
        for (const std::uint32_t hours : {24u, 720u}) {
            const auto found = points("hd_now", vault, hours);
            ASSERT_EQ(found.size(), 2u);
            EXPECT_EQ(found.front().createdAt, now - 4000) << "a finished step keeps its end";
            EXPECT_GE(found.back().createdAt, now);
            EXPECT_LE(found.back().createdAt, static_cast<std::uint64_t>(std::time(nullptr)));
        }
    }
}

// Before there are rollups, the trends come from the snapshots, which keep one value.
TEST_F(HealthDrilldownDb, ASnapshotsPointHasNoBand) {
    exec("DELETE FROM stats_snapshot");
    Snapshot::insertVault(vaultId, "vault.sync", {{"error_count_24h", 2}});
    const auto found = points("sync_errors_24h", vaultId);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_DOUBLE_EQ(found.front().value, 2.0);
    EXPECT_FALSE(found.front().min || found.front().avg || found.front().max);
}

}
