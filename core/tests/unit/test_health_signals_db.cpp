// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// What a sync run without an error stores and counts as (#698), and the database's counters measured from the stored
// snapshots after a restart.

#include "../helpers/db_suite.hpp"

#include "db/query/stats/DbStats.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Stats.hpp"
#include "ops/Vaults.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/DbStats.hpp"
#include "stats/model/VaultSyncHealth.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/Vault.hpp"

#include <ctime>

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
