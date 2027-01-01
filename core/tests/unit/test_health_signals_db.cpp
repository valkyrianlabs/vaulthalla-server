// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// What a sync run without an error stores and counts as (#698), what a run that the server's stop or a stall ended makes of its vault's
// state, how long runs are kept, and the database's counters measured from the stored
// snapshots after a restart.

#include "../helpers/db_suite.hpp"

#include "config/Registry.hpp"
#include "db/query/stats/DbStats.hpp"
#include "db/query/stats/RetentionStats.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Stats.hpp"
#include "ops/Vaults.hpp"
#include "ops/VaultSyncState.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/DbStats.hpp"
#include "stats/model/RetentionStats.hpp"
#include "stats/model/VaultSyncHealth.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/Vault.hpp"

#include <ctime>
#include <optional>
#include <string>
#include <vector>

namespace vh::test_health_signals_db {

using Event = sync::model::Event;

class HealthSignalsDbTest : public vh::test::db::Suite {
protected:
    inline static unsigned int vaults = 0;
    unsigned int vaultId = 0;

    static void SetUpTestSuite() { (void)setUpDbSuite("test_health_signals"); }
    static void TearDownTestSuite() {
        db::query::stats::DbStats::forgetHistoryForTesting();
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        vaultId = ops::vaults::create(superUser, {.name = "signals_" + std::to_string(++vaults),
                                                  .type = vault::model::VaultType::Local})->id;
    }

    void run(const Event::Status status, const std::string& error = "", const std::string& stall = "") const {
        const auto event = std::make_shared<Event>();
        event->vault_id = vaultId;
        event->timestamp_begin = std::time(nullptr);
        event->status = Event::Status::RUNNING;
        db::query::sync::Event::create(event);
        event->status = status;
        event->timestamp_end = std::time(nullptr);
        event->error_message = error;
        event->stall_reason = stall;
        db::query::sync::Event::upsert(event);
    }

    std::uint64_t count(const std::string& where) const {
        return db::Transactions::exec("test count", [&](pqxx::work& txn) {
            return txn.exec("SELECT count(*) FROM sync_event WHERE vault_id = $1 AND " + where, vaultId)
                .one_field_ref().as<std::uint64_t>();
        });
    }
};

TEST_F(HealthSignalsDbTest, ARunWithoutAnErrorIsNone) {
    run(Event::Status::SUCCESS);
    run(Event::Status::SUCCESS);
    EXPECT_EQ(count("error_code IS NULL AND error_message IS NULL AND stall_reason IS NULL"), 2u);
    // As servers before the fix stored them.
    db::Transactions::exec("test old rows", [&](pqxx::work& txn) {
        txn.exec("UPDATE sync_event SET error_code = '', error_message = '', stall_reason = '' WHERE vault_id = $1", vaultId);
    });

    auto health = db::query::sync::Stats::getVaultSyncHealth(vaultId);
    EXPECT_EQ(health->errorCount24h, 0u);
    EXPECT_EQ(health->errorCount7d, 0u);
    EXPECT_FALSE(health->lastErrorAfterLastSuccess);
    EXPECT_FALSE(health->lastErrorMessage);
    EXPECT_EQ(to_string(health->overallStatus), "healthy");

    run(Event::Status::ERROR, "the bucket said no");
    health = db::query::sync::Stats::getVaultSyncHealth(vaultId);
    EXPECT_EQ(health->errorCount24h, 1u);
    EXPECT_EQ(health->lastErrorMessage, "the bucket said no");
    EXPECT_EQ(to_string(health->overallStatus), "error");
}

TEST_F(HealthSignalsDbTest, AStallKeepsItsReason) {
    run(Event::Status::STALLED, "", "waiting for the budget");
    EXPECT_EQ(count("stall_reason = 'waiting for the budget' AND error_message IS NULL"), 1u);
    EXPECT_EQ(db::query::sync::Stats::getVaultSyncHealth(vaultId)->lastStallReason, "waiting for the budget");
}

// A run that began `ago` seconds ago; `heartbeat` is its last sign of life, also in seconds ago.
class SyncRunTruthDbTest : public HealthSignalsDbTest {
protected:
    unsigned int buckets = 0;

    void SetUp() override {
        HealthSignalsDbTest::SetUp();
        if (!IsSkipped()) sql("DELETE FROM sync_event");
    }

    static pqxx::result sql(const std::string& statement, const pqxx::params& params = {}) {
        return db::Transactions::exec("test sql", [&](pqxx::work& txn) { return txn.exec(statement, params); });
    }

    unsigned int bucket() {
        const auto name = "b" + std::to_string(vaultId) + "-" + std::to_string(++buckets);
        return sql("WITH k AS (INSERT INTO api_keys (user_id, name, provider, region, endpoint, access_key, "
                   "encrypted_secret_access_key, iv) VALUES ($1, $3::text, 'AWS', 'us-east-1', '', $3::text, '\\x00', '\\x00') RETURNING id) "
                   "INSERT INTO vault_remote (vault_id, api_key_id, bucket, name) SELECT $2, id, $3::text, $3::text FROM k RETURNING id",
                   pqxx::params{superUser->id, vaultId, name}).one_field_ref().as<unsigned int>();
    }

    unsigned int began(const int ago, const std::string& status, const std::optional<unsigned int> remote = {},
                       const std::optional<int> heartbeat = {}, const std::string& stall = "") const {
        return sql("INSERT INTO sync_event (vault_id, remote_id, status, timestamp_begin, timestamp_end, heartbeat_at, stall_reason) "
                   "VALUES ($1, $2, $3::text, CURRENT_TIMESTAMP - make_interval(secs => $4), "
                   "CASE WHEN $3::text IN ('pending', 'running') THEN NULL ELSE CURRENT_TIMESTAMP - make_interval(secs => $4) END, "
                   "CURRENT_TIMESTAMP - make_interval(secs => $5), NULLIF($6, '')) RETURNING id",
                   pqxx::params{vaultId, remote, status, ago, heartbeat, stall}).one_field_ref().as<unsigned int>();
    }

    void succeededLast(const int ago) const {
        sql("UPDATE sync SET last_success_at = CURRENT_TIMESTAMP - make_interval(secs => $2) WHERE vault_id = $1",
            pqxx::params{vaultId, ago});
    }

    std::shared_ptr<stats::model::VaultSyncHealth> health() const { return db::query::sync::Stats::getVaultSyncHealth(vaultId); }
    std::string state() const { return to_string(health()->currentState); }
    std::string overall() const { return to_string(health()->overallStatus); }
};

TEST_F(SyncRunTruthDbTest, ARunTheServersStopLeftOpenIsClosedAtTheStart) {
    const auto before = began(7200, "error");
    sql("UPDATE sync_event SET error_message = 'the bucket said no' WHERE id = $1", pqxx::params{before});
    const auto beaten = began(3600, "running", {}, 3000);
    const auto silent = began(1800, "pending");
    const auto finished = [&] {
        return sql("SELECT s::text FROM sync_event s WHERE id = $1", pqxx::params{before}).one_field_ref().as<std::string>();
    };
    const auto untouched = finished();
    EXPECT_EQ(state(), "stalled") << "its heartbeat is old";

    EXPECT_EQ(db::query::sync::Event::closeInterrupted(), 2u);
    EXPECT_EQ(db::query::sync::Event::closeInterrupted(), 0u);

    EXPECT_EQ(finished(), untouched);
    const auto runs = db::query::sync::Event::runs(vaultId, {});
    ASSERT_EQ(runs.size(), 3u);
    EXPECT_EQ(runs[0].id, silent);
    EXPECT_EQ(runs[0].ended_at, runs[0].started_at) << "no sign of life after its start";
    EXPECT_EQ(runs[1].id, beaten);
    EXPECT_EQ(runs[1].ended_at, runs[1].heartbeat_at);
    for (const auto i : {0u, 1u}) {
        EXPECT_EQ(runs[i].status, "cancelled");
        EXPECT_EQ(runs[i].stall_reason, db::query::sync::Event::kServerStopped);
        EXPECT_FALSE(runs[i].error_code || runs[i].error_message);
    }
}

TEST_F(SyncRunTruthDbTest, ARunTheServersStopEndedIsNoErrorAndNoStall) {
    succeededLast(7200);
    began(7200, "success");
    began(3600, "running", {}, 3000);
    db::query::sync::Event::closeInterrupted();

    auto now = health();
    EXPECT_EQ(now->errorCount24h, 0u);
    EXPECT_EQ(now->errorCount7d, 0u);
    EXPECT_EQ(now->activeRunCount, 0u);
    EXPECT_FALSE(now->lastErrorAfterLastSuccess);
    EXPECT_FALSE(now->lastStallReason) << "nothing stalled";
    EXPECT_EQ(to_string(now->currentState), "cancelled");
    EXPECT_EQ(to_string(now->overallStatus), "healthy");

    began(60, "success");
    succeededLast(60);
    now = health();
    EXPECT_EQ(to_string(now->currentState), "idle");
    EXPECT_EQ(to_string(now->overallStatus), "healthy");
}

TEST_F(SyncRunTruthDbTest, ASuccessClearsAStall) {
    began(7 * 3600, "stalled", {}, 7 * 3600, "over budget");
    began(6 * 3600, "stalled", {}, 6 * 3600, "over budget");
    auto now = health();
    EXPECT_EQ(now->stalledRunCount, 2u);
    EXPECT_EQ(now->activeRunCount, 0u) << "it has ended";
    EXPECT_FALSE(now->oldestActiveAgeSeconds || now->latestHeartbeatAgeSeconds);
    EXPECT_EQ(to_string(now->currentState), "stalled");

    const auto open = began(3600, "running", {}, 1);
    EXPECT_EQ(state(), "stalled") << "the run under way hasn't finished";
    EXPECT_EQ(health()->activeRunCount, 1u);
    sql("DELETE FROM sync_event WHERE id = $1", pqxx::params{open});

    began(60, "success");
    succeededLast(60);
    now = health();
    EXPECT_EQ(now->stalledRunCount, 0u);
    EXPECT_EQ(to_string(now->currentState), "idle");
    EXPECT_EQ(to_string(now->overallStatus), "healthy");

    began(30, "stalled");
    EXPECT_EQ(state(), "stalled");
    began(20, "error");
    EXPECT_EQ(state(), "error");
}

// Each bucket of a vault has runs of its own: one that works says nothing about one that doesn't.
TEST_F(SyncRunTruthDbTest, AStallIsClearedByItsOwnBucket) {
    const auto first = bucket(), second = bucket();
    began(300, "stalled", first);
    began(200, "success", second);
    EXPECT_EQ(state(), "stalled");
    began(100, "success", first);
    EXPECT_EQ(state(), "idle");

    // A bucket that is gone leaves its runs to the vault; nothing syncs with a paused one.
    began(90, "stalled");
    began(80, "success", second);
    EXPECT_EQ(state(), "idle");
    began(70, "stalled", first);
    began(60, "success", second);
    EXPECT_EQ(state(), "stalled");
    sql("UPDATE vault_remote SET state = 'paused' WHERE id = $1", pqxx::params{first});
    EXPECT_EQ(state(), "idle");
}

TEST_F(SyncRunTruthDbTest, TheEntryCapTakesOnlySuccessfulRuns) {
    const auto keepDays = config::Registry::get().sync.event_audit_retention_days;
    ASSERT_GT(keepDays, 9u);
    constexpr int day = 86400;
    std::vector<unsigned int> kept;
    for (const auto* status : {"error", "stalled", "cancelled", "running"}) {
        kept.push_back(began(9 * day, status));
        began(static_cast<int>(keepDays + 1) * day, status);
    }
    const auto oldSuccess = began(9 * day, "success");
    const auto other = ops::vaults::create(superUser, {.name = "signals_" + std::to_string(++vaults),
                                                       .type = vault::model::VaultType::Local})->id;
    const auto lastOfOther = sql("INSERT INTO sync_event (vault_id, status, timestamp_begin) VALUES ($1, 'success', "
                                 "CURRENT_TIMESTAMP - INTERVAL '8 days') RETURNING id", pqxx::params{other}).one_field_ref().as<unsigned int>();
    const auto cap = config::Registry::get().sync.event_audit_max_entries;
    sql("INSERT INTO sync_event (vault_id, status, timestamp_begin) SELECT $1, 'success', "
        "CURRENT_TIMESTAMP - make_interval(secs => n) FROM generate_series(1, $2::int + 10) n",
        pqxx::params{vaultId, cap});

    db::query::sync::Event::purgeOld();

    const auto there = [&](const unsigned int id) { return count("id = " + std::to_string(id)) == 1; };
    for (const auto id : kept) EXPECT_TRUE(there(id)) << "run " << id << " didn't succeed";
    EXPECT_EQ(count("status <> 'success'"), kept.size()) << "the others are past their days";
    EXPECT_FALSE(there(oldSuccess));
    EXPECT_EQ(count("status = 'success'"), cap);
    // Else the older failures that stay would be all there is to say about a vault that has long recovered.
    EXPECT_EQ(sql("SELECT count(*) FROM sync_event WHERE id = $1", pqxx::params{lastOfOther}).one_field_ref().as<int>(), 1)
        << "the newest success of a vault";
}

TEST_F(SyncRunTruthDbTest, AVaultKeepsItsNewestRunsThatDidNotSucceed) {
    const auto cap = config::Registry::get().sync.event_audit_max_entries;
    // A vault whose every pass stalls: a row a minute, all of them inside their days.
    sql("INSERT INTO sync_event (vault_id, status, timestamp_begin, timestamp_end) SELECT $1, 'stalled', "
        "CURRENT_TIMESTAMP - make_interval(secs => n * 60), CURRENT_TIMESTAMP - make_interval(secs => n * 60) "
        "FROM generate_series(1, $2::int + 25) n", pqxx::params{vaultId, cap});
    const auto open = began(3 * 86400, "running");
    const auto other = ops::vaults::create(superUser, {.name = "signals_" + std::to_string(++vaults),
                                                       .type = vault::model::VaultType::Local})->id;
    sql("INSERT INTO sync_event (vault_id, status, timestamp_begin) SELECT $1, 'error', CURRENT_TIMESTAMP - make_interval(days => n) "
        "FROM generate_series(5, 7) n", pqxx::params{other});
    const auto of = [&](const unsigned int vault, const std::string& where) {
        return sql("SELECT count(*) FROM sync_event WHERE vault_id = $1 AND " + where, pqxx::params{vault}).one_field_ref().as<unsigned int>();
    };

    db::query::sync::Event::purgeOld();

    EXPECT_EQ(of(vaultId, "status = 'stalled'"), cap) << "its newest, no more";
    EXPECT_EQ(of(vaultId, "status = 'stalled' AND timestamp_begin > CURRENT_TIMESTAMP - INTERVAL '2 minutes'"), 1u) << "the newest stay";
    EXPECT_EQ(of(vaultId, "id = " + std::to_string(open)), 1u) << "an open run is never taken";
    EXPECT_EQ(of(other, "status = 'error'"), 3u) << "one vault's runs don't push out another's";
}

// What the card says now about a vault's syncs: nothing but the finding of that class, or nullptr.
class SyncFindingsDbTest : public SyncRunTruthDbTest {
protected:
    stats::model::DashboardCardSummary card;

    const stats::model::DashboardIssueSummary* raised(const std::string& code) {
        stats::model::DashboardOverviewRequest request;
        request.cards.push_back({.id = "system.storage", .variant = "tiles", .size = "2x1"});
        card = stats::model::DashboardOverview::snapshot(request).cards.at(0);
        for (const auto* list : {&card.errors, &card.warnings})
            for (const auto& issue : *list)
                if (issue.code == code) return &issue;
        return nullptr;
    }
    std::string name() const { return "signals_" + std::to_string(vaults); }

    // The state storage.vault.get has of the vault, which the findings have to agree with; storage.vault.list reads the same.
    ops::vaults::SyncState state() {
        using Kind = ops::vaults::SyncState::Kind;
        const auto out = ops::vaults::SyncStates(superUser, vaultId).of(vaultId);
        EXPECT_EQ(ops::vaults::toJson(ops::vaults::SyncStates(superUser).of(vaultId)), ops::vaults::toJson(out));
        EXPECT_EQ(out.kind == Kind::Failing, raised("system.storage.sync_failing") != nullptr);
        EXPECT_EQ(out.kind == Kind::Stalling, raised("system.storage.sync_stalling") != nullptr);
        EXPECT_EQ(out.since.has_value(), out.kind == Kind::Failing || out.kind == Kind::Stalling);
        return out;
    }
};

TEST_F(SyncFindingsDbTest, AVaultsStateSaysWhatTheFindingsSay) {
    using Kind = ops::vaults::SyncState::Kind;
    const auto ago = [](const ops::vaults::SyncState& of) { return of.since ? std::time(nullptr) - *of.since : -1; };
    EXPECT_EQ(state().kind, Kind::Unknown) << "nothing ran yet";
    began(4000, "success");
    EXPECT_EQ(state().kind, Kind::Ok);
    began(3000, "error");
    began(2000, "error");
    EXPECT_EQ(state().kind, Kind::Ok) << "twice may happen";
    const auto last = began(1000, "error");
    sql("UPDATE sync_event SET error_message = E'the bucket\n  said no\n' WHERE id = $1", pqxx::params{last});
    auto now = state();
    EXPECT_EQ(now.kind, Kind::Failing);
    EXPECT_NEAR(ago(now), 3000, 60) << "since the first of them";
    EXPECT_EQ(now.reason, "the bucket said no") << "in one line";
    sql("UPDATE sync SET enabled = FALSE WHERE vault_id = $1", pqxx::params{vaultId});
    EXPECT_EQ(state().kind, Kind::Unknown) << "sync is off";
    sql("UPDATE sync SET enabled = TRUE WHERE vault_id = $1", pqxx::params{vaultId});

    const auto first = bucket(), second = bucket();
    for (const int at : {900, 800, 700}) began(at, "success", first);
    for (const int at : {600, 500, 400}) began(at, "stalled", first, {}, "S3 request budget exceeded for PUT");
    for (const int at : {650, 550, 450}) began(at, "stalled", second, {}, "S3 request budget exceeded for GET");
    now = state();
    EXPECT_EQ(now.kind, Kind::Stalling);
    EXPECT_NEAR(ago(now), 650, 60);
    EXPECT_TRUE(now.reason && now.reason->ends_with("-2: S3 request budget exceeded for GET")) << "of the bucket that has longest: " << now.reason.value_or("");

    // Another finding tells these: not stalling here, and not said to be fine.
    sql("UPDATE sync_event SET stall_reason = 'waiting for disk space: 1 GB free' WHERE status = 'stalled'");
    EXPECT_EQ(state().kind, Kind::Unknown);
    began(100, "success", first);
    began(90, "success", second);
    EXPECT_EQ(state().kind, Kind::Ok);
}

TEST_F(SyncFindingsDbTest, AFailingVaultIsNamedWithHowOftenItFailed) {
    began(900, "error");
    began(800, "success");
    for (int i = 7; i > 0; --i) {
        began(i * 60, "error");
        began(i * 60 - 10, "stalled");   // changes nothing
    }
    const auto* failing = raised("system.storage.sync_failing");
    ASSERT_TRUE(failing);
    EXPECT_EQ(failing->why.evidence.front().value, 7.0) << "since its last success";
    EXPECT_EQ(failing->why.evidence.front().threshold, 3.0);
    ASSERT_EQ(failing->why.subjects.size(), 1u);
    EXPECT_EQ(failing->why.subjects.front().id, std::to_string(vaultId));
    EXPECT_EQ(failing->why.subjects.front().name, name());
    EXPECT_TRUE(failing->message.starts_with("Vault \"" + name() + "\" has failed every recent sync.")) << failing->message;
    EXPECT_FALSE(raised("system.storage.sync_stalling")) << "one state, one finding";
}

TEST_F(SyncFindingsDbTest, AVaultWhoseRunsKeepStallingIsToldWithTheReason) {
    const auto first = bucket(), second = bucket();
    const std::string limit = "S3 request budget exceeded for PUT";
    began(500, "success", first);
    began(400, "stalled", first, {}, "the reason before");
    began(300, "stalled", first, {}, limit);
    EXPECT_FALSE(raised("system.storage.sync_stalling")) << "twice may happen";
    began(200, "stalled", first, {}, limit);
    began(100, "success", second);
    began(50, "cancelled", first, {}, "The server stopped during this run.");
    const auto* stalling = raised("system.storage.sync_stalling");
    ASSERT_TRUE(stalling);
    EXPECT_EQ(stalling->severity, "warning");
    EXPECT_NE(card.severity, "healthy");
    EXPECT_EQ(stalling->why.evidence.front().value, 3.0);
    ASSERT_EQ(stalling->why.subjects.size(), 1u);
    EXPECT_EQ(stalling->why.subjects.front().name, name());
    EXPECT_EQ(stalling->why.subjects.front().detail, "b" + std::to_string(vaultId) + "-1: " + limit) << "which of its buckets";
    EXPECT_NE(stalling->message.find("\"" + name() + "\""), std::string::npos) << stalling->message;
    EXPECT_FALSE(raised("system.storage.sync_failing"));

    sql("UPDATE vault_remote SET state = 'paused' WHERE id = $1", pqxx::params{first});
    EXPECT_FALSE(raised("system.storage.sync_stalling")) << "paused: nobody waits for it";
    sql("UPDATE vault_remote SET state = 'active' WHERE id = $1", pqxx::params{first});
    EXPECT_TRUE(raised("system.storage.sync_stalling"));
    began(10, "success", first);
    EXPECT_FALSE(raised("system.storage.sync_stalling"));
}

// Whoever stopped them: nothing is wrong with the vault, in the findings as in its state. Nor do they hide what is wrong.
TEST_F(SyncFindingsDbTest, CancelledRunsAreNoFinding) {
    using Kind = ops::vaults::SyncState::Kind;
    const auto only = bucket();
    const auto cancelled = [&](const int from) {
        for (int i = 5; i > 0; --i) began(from + i * 10, "cancelled", only, {}, "The bucket was paused.");
    };
    began(9000, "success", only);
    cancelled(8000);
    EXPECT_EQ(state().kind, Kind::Ok);   // which compares it with both findings
    EXPECT_EQ(health()->errorCount24h, 0u);
    EXPECT_EQ(overall(), "healthy");
    for (const int at : {7000, 6000, 5000}) began(at, "error", only);
    cancelled(4000);
    EXPECT_EQ(state().kind, Kind::Failing);
    EXPECT_EQ(health()->errorCount24h, 3u);
    began(3500, "success", only);
    for (const int at : {3000, 2000, 1000}) began(at, "stalled", only, {}, "S3 request budget exceeded for PUT");
    cancelled(100);
    EXPECT_EQ(state().kind, Kind::Stalling);
}

TEST_F(SyncFindingsDbTest, AStoppedBucketIsToldByItsVaultsName) {
    sql("UPDATE vault_remote SET stopped_at = CURRENT_TIMESTAMP WHERE id = $1", pqxx::params{bucket()});
    const auto stopped = raised("system.storage.bucket_stopped");
    ASSERT_TRUE(stopped);
    EXPECT_NE(stopped->message.find("vault \"" + name() + "\""), std::string::npos) << stopped->message;
    ASSERT_EQ(stopped->why.subjects.size(), 1u);
    EXPECT_EQ(stopped->why.subjects.front().name, name());
}

// The sync history is cleaned once an hour and the audit trail once a day, so there is always something just past its time.
TEST_F(SyncRunTruthDbTest, WhatWaitsForTheNextCleanupIsNotLate) {
    const auto& cfg = config::Registry::get();
    const auto stats = [] { return db::query::stats::RetentionStats::snapshot(); };
    const auto before = stats();
    const auto kept = static_cast<int>(cfg.sync.event_audit_retention_days) * 86400;
    const auto trail = static_cast<long long>(cfg.auditing.trail.retention_days.count()) * 86400;
    const auto expiry = static_cast<long long>(cfg.caching.thumbnails.expiry_days) * 86400;
    const auto audited = [](const long long ago) {
        sql("INSERT INTO audit_event (seq, occurred_us, level, action, outcome, message, prev_hash, hash) SELECT LEAST(MIN(seq), 0) - 1, "
            "((EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) - $1::bigint) * 1000000)::bigint, 'info', 'test', 'info', 'x', decode(repeat('00', 32), 'hex'), "
            "decode(repeat('00', 32), 'hex') FROM audit_event", pqxx::params{ago});
    };
    const auto file = sql("INSERT INTO fs_entry (vault_id, parent_id, name, path, created_by, last_modified_by) "
                          "SELECT $1, MIN(id), 'f', '/f', $2, $2 FROM fs_entry WHERE vault_id = $1 RETURNING id",
                          pqxx::params{vaultId, superUser->id}).one_field_ref().as<unsigned int>();
    sql("INSERT INTO files (fs_entry_id, size_bytes, encryption_iv, encrypted_with_key_version, object_uid) "
        "VALUES ($1, 1, '', 1, gen_random_uuid())", pqxx::params{file});
    const auto cached = [&](const long long ago, const std::string& path) {
        sql("INSERT INTO cache_index (vault_id, file_id, path, type, size, last_accessed) VALUES ($1, $4, $2, 'thumbnail', 1, "
            "CURRENT_TIMESTAMP - $3::bigint * INTERVAL '1 second')", pqxx::params{vaultId, path, ago, file});
    };
    began(kept + 3000, "success");
    audited(trail + 80000);
    cached(expiry + 600, "/a");
    auto now = stats();
    EXPECT_EQ(now->syncEventsPastRetentionCount, 0u);
    EXPECT_EQ(now->auditLogEntriesPastRetentionCount, before->auditLogEntriesPastRetentionCount);
    EXPECT_EQ(now->cacheEntriesExpired, before->cacheEntriesExpired);

    began(kept + 3 * 86400, "success");
    audited(trail + 3 * 86400);
    cached(expiry + 3 * 86400, "/b");
    now = stats();
    EXPECT_EQ(now->syncEventsPastRetentionCount, 1u) << "two cleanups and more went by";
    EXPECT_EQ(now->auditLogEntriesPastRetentionCount, before->auditLogEntriesPastRetentionCount + 1);
    EXPECT_EQ(now->cacheEntriesExpired, before->cacheEntriesExpired + 1);
    EXPECT_EQ(now->cleanupStatus, "warning");
    EXPECT_EQ(db::query::stats::RetentionStats::snapshotForVault(vaultId)->syncEventsPastRetentionCount, 1u);
    sql("DELETE FROM cache_index WHERE vault_id = $1", pqxx::params{vaultId});
}

// Files that wait for a decision, a stopped bucket, a price budget and a restricted bucket have findings of their own.
TEST_F(SyncFindingsDbTest, AStallWithAFindingOfItsOwnIsNotToldTwice) {
    for (const auto* reason : {"2 file(s) changed on both sides and wait for your decision",
                               "5 file(s) differ from the bucket and stay as they are; 2 of them wait for your decision",
                               "bucket_stopped: b isn't the bucket this vault knew", "bucket_ahead: newer", "S3 price budget would be exceeded",
                               "skipped: remote read-only (moving)", "manifest_publish_unsupported: no conditional writes",
                               "waiting for disk space: 1 GB free"}) {
        sql("DELETE FROM sync_event");
        for (int i = 3; i > 0; --i) began(i * 60, "stalled", {}, {}, reason);
        EXPECT_FALSE(raised("system.storage.sync_stalling")) << reason;
    }
    began(10, "stalled", {}, {}, "S3 request budget exceeded for PUT");
    EXPECT_TRUE(raised("system.storage.sync_stalling")) << "what stops it now is the limit";
}

TEST_F(HealthSignalsDbTest, DatabaseWindowsStartFromTheStoredSnapshots) {
    using db::query::stats::DbStats;
    const auto store = [](const long long deadlocks, const long long temp, const int minutesAgo, const std::string& extra) {
        db::Transactions::exec("test snapshot", [&](pqxx::work& txn) {
            txn.exec("INSERT INTO stats_snapshot (scope, snapshot_type, payload, created_at) VALUES ('system', 'system.db', "
                     "jsonb_build_object('connected', true, 'deadlocks', $1::bigint, 'temp_bytes', $2::bigint) || $3::jsonb, "
                     "CURRENT_TIMESTAMP - $4::int * INTERVAL '1 minute')",
                     pqxx::params{deadlocks, temp, extra, minutesAgo});
        });
    };
    DbStats::forgetHistoryForTesting();
    auto stats = DbStats::snapshot();
    ASSERT_TRUE(stats->connected) << stats->error.value_or("");
    EXPECT_FALSE(stats->deadlocks24h);
    EXPECT_FALSE(stats->cacheHitRatio);

    // PostgreSQL's statistics were reset since: a lifetime of 1000 deadlocks is no news.
    store(1000000, 1LL << 50, 90, "{}");
    // An older server's row without block counters, then ours.
    store(0, 0, 60, "{}");
    store(0, 0, 30, R"({"blks_hit": 0, "blks_read": 0})");
    DbStats::forgetHistoryForTesting();
    stats = DbStats::snapshot();
    ASSERT_TRUE(stats->connected) << stats->error.value_or("");
    EXPECT_EQ(stats->deadlocks24h, stats->deadlocks);
    EXPECT_EQ(stats->tempBytes24h, stats->tempBytes);
    const auto asked = stats->blocksHit + stats->blocksRead;
    EXPECT_EQ(stats->cacheHitRatio.has_value(), asked >= stats::model::kDbCacheHitMinBlocks);
}

// Every card of a running server that isn't healthy has a finding, whatever this one's state is.
TEST_F(HealthSignalsDbTest, EveryUnhealthyCardSaysWhy) {
    const auto overview = stats::model::DashboardOverview::snapshot();
    EXPECT_EQ(overview.cards.size(), 17u);
    for (const auto& card : overview.cards) {
        EXPECT_FALSE(card.severity != "healthy" && card.severity != "info" && card.warnings.empty() && card.errors.empty())
            << card.id << " is " << card.severity;
        EXPECT_TRUE(card.available) << card.id << ": " << card.unavailableReason.value_or("");
    }
}

}
