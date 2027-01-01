#include "stats/model/DbStats.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

namespace vh::stats::model {

namespace {

template <typename T>
nlohmann::json nullableDbValue(const std::optional<T>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

}

std::vector<DbConcern> dbConcerns(const DbStats& stats) {
    std::vector<DbConcern> out;
    if (!stats.connected) return out;

    if (stats.connectionsMax && *stats.connectionsMax > 0) {
        const auto ratio = static_cast<double>(stats.connectionsTotal) / static_cast<double>(*stats.connectionsMax);
        const bool critical = ratio >= kDbConnectionsCritical;
        if (ratio >= kDbConnectionsWarning)
            out.push_back({.metricKey = "connections", .severity = critical ? "error" : "warning",
                           .message = std::to_string(stats.connectionsTotal) + " of " + std::to_string(*stats.connectionsMax) +
                                      " database connections are in use.",
                           .evidence = {.rule = "db.connections", .label = "Database connections in use", .value = ratio,
                                        .unit = "ratio", .comparison = "gte",
                                        .threshold = critical ? kDbConnectionsCritical : kDbConnectionsWarning}});
    }
    if (const auto age = stats.oldestTransactionAgeSeconds; age && *age >= kDbOldestTransactionWarningSeconds) {
        const bool critical = *age >= kDbOldestTransactionCriticalSeconds;
        out.push_back({.metricKey = "oldest_tx",
                       .severity = critical ? "error" : "warning",
                       .message = "A database transaction has been open for " + health::counted(*age / 3600, "hour") + ".",
                       .evidence = {.rule = "db.oldest_transaction", .label = "Oldest open transaction", .metricKey = "oldest_tx",
                                    .value = static_cast<double>(*age), .unit = "seconds", .comparison = "gte",
                                    .threshold = static_cast<double>(critical ? kDbOldestTransactionCriticalSeconds
                                                                              : kDbOldestTransactionWarningSeconds)}});
    }
    if (const auto deadlocks = stats.deadlocks24h.value_or(0); deadlocks > 0)
        out.push_back({.metricKey = "deadlocks", .severity = "warning",
                       .message = health::counted(deadlocks, "database deadlock") + " in the last 24 hours.",
                       .evidence = health::anyOf("db.deadlocks", "Database deadlocks", deadlocks, "deadlocks", kDbDayWindowSeconds)});
    return out;
}

std::string dbStatus(const DbStats& stats) {
    if (!stats.connected) return "critical";
    const auto concerns = dbConcerns(stats);
    if (std::ranges::any_of(concerns, [](const DbConcern& c) { return c.severity == "error"; })) return "critical";
    return concerns.empty() ? "healthy" : "warning";
}

void to_json(nlohmann::json& j, const DbTableStats& table) {
    j = nlohmann::json{
        {"table_name", table.tableName},
        {"total_bytes", table.totalBytes},
        {"table_bytes", table.tableBytes},
        {"index_bytes", table.indexBytes},
        {"row_estimate", table.rowEstimate},
    };
}

void to_json(nlohmann::json& j, const DbStats& stats) {
    j = nlohmann::json{
        {"connected", stats.connected},
        {"status", stats.status},
        {"error", nullableDbValue(stats.error)},
        {"database_name", nullableDbValue(stats.databaseName)},
        {"db_size_bytes", stats.dbSizeBytes},
        {"connections_active", stats.connectionsActive},
        {"connections_idle", stats.connectionsIdle},
        {"connections_idle_in_transaction", stats.connectionsIdleInTransaction},
        {"connections_total", stats.connectionsTotal},
        {"connections_max", nullableDbValue(stats.connectionsMax)},
        {"cache_hit_ratio", nullableDbValue(stats.cacheHitRatio)},
        {"pg_stat_statements_enabled", stats.pgStatStatementsEnabled},
        {"slow_query_count", nullableDbValue(stats.slowQueryCount)},
        {"deadlocks", stats.deadlocks},
        {"temp_bytes", stats.tempBytes},
        {"deadlocks_24h", nullableDbValue(stats.deadlocks24h)},
        {"temp_bytes_24h", nullableDbValue(stats.tempBytes24h)},
        {"oldest_transaction_age_seconds", nullableDbValue(stats.oldestTransactionAgeSeconds)},
        {"largest_tables", stats.largestTables},
        {"checked_at", stats.checkedAt},
    };
}

}
