#include "db/query/stats/DbStats.hpp"

#include "db/Transactions.hpp"
#include "log/Registry.hpp"
#include "stats/model/DbCounterHistory.hpp"
#include "stats/model/DbStats.hpp"

#include <chrono>
#include <exception>
#include <mutex>
#include <pqxx/pqxx>

namespace vh::db::query::stats {

namespace {

using vh::stats::model::DbCounterSample;
using vh::stats::model::DbTableStats;

std::uint64_t unixTimestamp() {
    return static_cast<std::uint64_t>(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
}

std::uint64_t asUInt64(pqxx::row_ref row, const char* column) {
    const auto field = row[column];
    if (field.is_null()) return 0;
    const auto value = field.as<long long>();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0;
}

std::optional<std::uint64_t> optionalUInt64(pqxx::row_ref row, const char* column) {
    const auto field = row[column];
    if (field.is_null()) return std::nullopt;
    const auto value = field.as<long long>();
    if (value < 0) return std::nullopt;
    return static_cast<std::uint64_t>(value);
}

std::optional<std::string> optionalString(pqxx::row_ref row, const char* column) {
    const auto field = row[column];
    if (field.is_null()) return std::nullopt;
    const auto value = field.as<std::string>();
    return value.empty() ? std::nullopt : std::optional<std::string>(value);
}

void applySummary(vh::stats::model::DbStats& stats, const pqxx::result& res) {
    if (res.empty()) return;
    const auto row = res.one_row_ref();
    stats.databaseName = optionalString(row, "database_name");
    stats.dbSizeBytes = asUInt64(row, "db_size_bytes");
    stats.connectionsMax = optionalUInt64(row, "connections_max");
    stats.blocksHit = asUInt64(row, "blks_hit");
    stats.blocksRead = asUInt64(row, "blks_read");
    stats.deadlocks = asUInt64(row, "deadlocks");
    stats.tempBytes = asUInt64(row, "temp_bytes");
    stats.oldestTransactionAgeSeconds = optionalUInt64(row, "oldest_transaction_age_seconds");
}

void applyConnections(vh::stats::model::DbStats& stats, const pqxx::result& res) {
    for (const auto& row : res) {
        const auto state = row["state"].as<std::string>("");
        const auto count = asUInt64(row, "count");
        stats.connectionsTotal += count;
        if (state == "active") stats.connectionsActive += count;
        else if (state == "idle") stats.connectionsIdle += count;
        else if (state == "idle in transaction") stats.connectionsIdleInTransaction += count;
    }
}

std::vector<DbTableStats> tablesFromResult(const pqxx::result& res) {
    std::vector<DbTableStats> tables;
    tables.reserve(res.size());
    for (const auto& row : res) {
        tables.push_back({
            .tableName = row["table_name"].as<std::string>(""),
            .totalBytes = asUInt64(row, "total_bytes"),
            .tableBytes = asUInt64(row, "table_bytes"),
            .indexBytes = asUInt64(row, "index_bytes"),
            .rowEstimate = asUInt64(row, "row_estimate"),
        });
    }
    return tables;
}

// One history for the process: the console, the health notifier and SnapshotService all read through here.
struct CounterHistory {
    std::mutex mutex;
    bool seeded = false;
    vh::stats::model::DbCounterHistory samples;
};

CounterHistory& counterHistory() {
    static CounterHistory held;
    return held;
}

std::vector<DbCounterSample> storedCounters() {
    return Transactions::exec("DbStats::storedCounters", [](pqxx::work& txn) {
        std::vector<DbCounterSample> out;
        for (const auto& row : txn.exec(pqxx::prepped{"db_stats.counter_history"}))
            out.push_back({.at = asUInt64(row, "sampled_at"),
                           .deadlocks = asUInt64(row, "deadlocks"),
                           .tempBytes = asUInt64(row, "temp_bytes"),
                           .hasBlocks = !row["blks_hit"].is_null() && !row["blks_read"].is_null(),
                           .blocksHit = asUInt64(row, "blks_hit"),
                           .blocksRead = asUInt64(row, "blks_read")});
        return out;
    });
}

// Fills in what only the counters' past can say.
void applyHistory(vh::stats::model::DbStats& stats, const DbCounterSample& now) {
    auto& history = counterHistory();
    std::scoped_lock lock(history.mutex);
    if (!history.seeded) {
        try {
            history.samples.seed(storedCounters());
            history.seeded = true;
        } catch (const std::exception& e) {
            log::Registry::db()->warn("[DbStats] stored counters not read, windows start now: {}", e.what());
        }
    }

    using vh::stats::model::kDbCacheHitMinBlocks;
    if (const auto day = history.samples.increase(now, vh::stats::model::kDbDayWindowSeconds, false)) {
        stats.deadlocks24h = day->deadlocks;
        stats.tempBytes24h = day->tempBytes;
    }
    if (const auto hour = history.samples.increase(now, vh::stats::model::kDbCacheHitWindowSeconds, true)) {
        const auto asked = hour->blocksHit + hour->blocksRead;
        if (asked >= kDbCacheHitMinBlocks)
            stats.cacheHitRatio = static_cast<double>(hour->blocksHit) / static_cast<double>(asked);
    }
    history.samples.observe(now);
}

std::optional<std::uint64_t> slowQueryCount() {
    try {
        return Transactions::exec("DbStats::slowQueryCount", [](pqxx::work& txn) -> std::optional<std::uint64_t> {
            const auto res = txn.exec(R"SQL(
                SELECT COUNT(*) AS count
                FROM pg_stat_statements
                WHERE calls > 0
                  AND mean_exec_time >= 1000.0;
            )SQL");

            if (res.empty()) return 0;
            return asUInt64(res.one_row_ref(), "count");
        });
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

}

std::shared_ptr<vh::stats::model::DbStats> DbStats::snapshot() {
    auto stats = std::make_shared<vh::stats::model::DbStats>();
    stats->checkedAt = unixTimestamp();
    std::uint64_t sampledAt = 0;

    try {
        Transactions::exec("DbStats::snapshot", [&](pqxx::work& txn) {
            stats->connected = true;
            const auto summary = txn.exec(pqxx::prepped{"db_stats.summary"});
            applySummary(*stats, summary);
            sampledAt = asUInt64(summary.one_row_ref(), "sampled_at");
            applyConnections(*stats, txn.exec(pqxx::prepped{"db_stats.connections"}));
            const auto extension = txn.exec(pqxx::prepped{"db_stats.pg_stat_statements_enabled"});
            stats->pgStatStatementsEnabled = !extension.empty() && extension.one_row_ref()["enabled"].as<bool>(false);
            stats->largestTables = tablesFromResult(txn.exec(pqxx::prepped{"db_stats.largest_tables"}));
        });

        applyHistory(*stats, {.at = sampledAt, .deadlocks = stats->deadlocks, .tempBytes = stats->tempBytes,
                              .blocksHit = stats->blocksHit, .blocksRead = stats->blocksRead});
        if (stats->pgStatStatementsEnabled) stats->slowQueryCount = slowQueryCount();
    } catch (const std::exception& e) {
        stats->connected = false;
        stats->status = "critical";
        stats->error = e.what();
        return stats;
    }

    stats->status = vh::stats::model::dbStatus(*stats);
    return stats;
}

void DbStats::forgetHistoryForTesting() {
    auto& history = counterHistory();
    std::scoped_lock lock(history.mutex);
    history.seeded = false;
    history.samples = {};
}

}
