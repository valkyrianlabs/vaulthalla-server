#pragma once

#include "health/Evidence.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace vh::stats::model {

// Age of the oldest open transaction (other than the stats query's own) that DbStats classifies as warning/critical
// and the dashboard's oldest_tx metric tones the same way. A transaction held this long blocks vacuum.
inline constexpr std::uint64_t kDbOldestTransactionWarningSeconds = 3600;
inline constexpr std::uint64_t kDbOldestTransactionCriticalSeconds = 86400;

// The cache hit ratio covers the last hour, and nothing is said about it below this many blocks asked for (80 MB).
inline constexpr std::uint64_t kDbCacheHitWindowSeconds = 3600;
inline constexpr std::uint64_t kDbCacheHitMinBlocks = 10000;
inline constexpr std::uint64_t kDbDayWindowSeconds = 86400;
// Connections in use, of max_connections.
inline constexpr double kDbConnectionsWarning = 0.80;
inline constexpr double kDbConnectionsCritical = 0.95;

struct DbTableStats {
    std::string tableName;
    std::uint64_t totalBytes = 0;
    std::uint64_t tableBytes = 0;
    std::uint64_t indexBytes = 0;
    std::uint64_t rowEstimate = 0;
};

struct DbStats {
    bool connected = false;
    std::string status = "unknown";
    std::optional<std::string> error;

    std::optional<std::string> databaseName;
    std::uint64_t dbSizeBytes = 0;

    std::uint64_t connectionsActive = 0;
    std::uint64_t connectionsIdle = 0;
    std::uint64_t connectionsIdleInTransaction = 0;
    std::uint64_t connectionsTotal = 0;
    std::optional<std::uint64_t> connectionsMax;

    // Over the last kDbCacheHitWindowSeconds; unset below kDbCacheHitMinBlocks. Shown, never judged: how well PostgreSQL
    // caches depends on whatever else it serves, and is not Vaulthalla's to answer for.
    std::optional<double> cacheHitRatio;
    bool pgStatStatementsEnabled = false;
    std::optional<std::uint64_t> slowQueryCount;
    // PostgreSQL's own counters, since its statistics were last reset: they only grow, so they say nothing about now.
    std::uint64_t deadlocks = 0;
    std::uint64_t tempBytes = 0;
    std::uint64_t blocksHit = 0;    // kept in the stored snapshots (SnapshotService), not in to_json
    std::uint64_t blocksRead = 0;
    // What they grew by in the last kDbDayWindowSeconds, or since the first sample when that is more recent; unset
    // without an earlier sample.
    std::optional<std::uint64_t> deadlocks24h;
    std::optional<std::uint64_t> tempBytes24h;
    // nullopt while connected means no other transaction is open; when disconnected it means not measured.
    std::optional<std::uint64_t> oldestTransactionAgeSeconds;

    std::vector<DbTableStats> largestTables;
    std::uint64_t checkedAt = 0;
};

// One thing wrong with the database: the one rule behind its status, its findings and the tone of the metric.
struct DbConcern {
    std::string metricKey;   // the database card's metric
    std::string severity;    // "error" or "warning"
    std::string message;     // a whole sentence
    health::Evidence evidence;
};

// None while disconnected: that is a finding of its own.
[[nodiscard]] std::vector<DbConcern> dbConcerns(const DbStats& stats);
// "critical", "warning" or "healthy".
[[nodiscard]] std::string dbStatus(const DbStats& stats);

void to_json(nlohmann::json& j, const DbTableStats& table);
void to_json(nlohmann::json& j, const DbStats& stats);

}
