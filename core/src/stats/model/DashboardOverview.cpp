#include "stats/model/DashboardOverview.hpp"
#include "stats/model/SyncTroubles.hpp"

#include "db/query/stats/DbStats.hpp"
#include "db/query/stats/OperationStats.hpp"
#include "db/query/stats/RetentionStats.hpp"
#include "db/query/stats/Snapshot.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/vault/Vault.hpp"
#include "diag/rules/Service.hpp"
#include "fs/cache/Registry.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/CacheStats.hpp"
#include "stats/model/ConnectionStats.hpp"
#include "stats/model/DbStats.hpp"
#include "stats/model/FuseStats.hpp"
#include "stats/model/OperationStats.hpp"
#include "stats/model/RetentionStats.hpp"
#include "stats/model/StatsTrends.hpp"
#include "stats/model/StorageBackendStats.hpp"
#include "stats/model/SystemHealth.hpp"
#include "stats/model/ThreadPoolStats.hpp"
#include "storage/s3/pricing/PriceBudget.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"
#include "sync/Outside.hpp"
#include "config/Registry.hpp"
#include "units/Size.hpp"
#include "vault/LocalSpaceMover.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <exception>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <system_error>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace vh::stats::model {

namespace {

struct DashboardOverviewSectionDescriptor {
    std::string id;
    std::string title;
    std::string description;
    std::string href;
};

struct DashboardOverviewCardDescriptor {
    std::string id;
    std::string sectionId;
    std::string title;
    std::string description;
    std::string href;
    std::string variant;
    std::string size;
};

std::uint64_t dashboardOverviewUnixTimestamp() {
    return static_cast<std::uint64_t>(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
}

template <typename T>
nlohmann::json dashboardOverviewNullable(const std::optional<T>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

int dashboardOverviewSeverityRank(const std::string& severity) {
    if (severity == "error") return 5;
    if (severity == "warning") return 4;
    if (severity == "unknown") return 3;
    if (severity == "info") return 2;
    if (severity == "unavailable") return 1;
    return 0;
}

std::string dashboardOverviewWorstSeverity(const std::string& a, const std::string& b) {
    return dashboardOverviewSeverityRank(b) > dashboardOverviewSeverityRank(a) ? b : a;
}

std::string dashboardOverviewSeverityFromStatus(const std::string& status) {
    if (status == "healthy" || status == "idle" || status == "normal" || status == "ready") return "healthy";
    if (status == "info" || status == "syncing" || status == "success") return "info";
    if (status == "warning" || status == "degraded" || status == "pressured" || status == "stale") return "warning";
    if (status == "error" || status == "critical" || status == "saturated" || status == "failing" || status == "stalled" || status == "diverged" || status == "overdue") return "error";
    if (status == "unavailable" || status == "disabled") return "unavailable";
    return "unknown";
}

std::string dashboardOverviewFormatCount(const std::uint64_t value) {
    return std::to_string(value);
}

std::string dashboardOverviewFormatRatio(const double value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%.2fx", value);
    return buffer;
}

std::string dashboardOverviewFormatPercent(const double ratio) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%.1f%%", ratio * 100.0);
    return buffer;
}

std::string dashboardOverviewFormatDuration(const std::uint64_t seconds) {
    char buffer[48];
    if (seconds >= 86400) {
        std::snprintf(buffer, sizeof(buffer), "%llud", static_cast<unsigned long long>(seconds / 86400));
    } else if (seconds >= 3600) {
        std::snprintf(buffer, sizeof(buffer), "%lluh", static_cast<unsigned long long>(seconds / 3600));
    } else if (seconds >= 60) {
        std::snprintf(buffer, sizeof(buffer), "%llum", static_cast<unsigned long long>(seconds / 60));
    } else {
        std::snprintf(buffer, sizeof(buffer), "%llus", static_cast<unsigned long long>(seconds));
    }
    return buffer;
}

std::string dashboardOverviewFormatMillis(const double ms) {
    char buffer[48];
    std::snprintf(buffer, sizeof(buffer), "%.1f ms", ms);
    return buffer;
}

std::string dashboardOverviewFormatOptionalDuration(const std::optional<std::uint64_t>& seconds) {
    return seconds ? dashboardOverviewFormatDuration(*seconds) : "none";
}

std::uint64_t dashboardOverviewMapCount(const std::map<std::string, std::uint64_t>& values, const std::string& key) {
    const auto it = values.find(key);
    return it == values.end() ? 0 : it->second;
}

std::optional<double> dashboardOverviewOptionalDouble(const std::optional<std::uint64_t>& value) {
    return value ? std::optional<double>(static_cast<double>(*value)) : std::nullopt;
}

void dashboardOverviewAddMetric(
    DashboardCardSummary& card,
    std::string key,
    std::string label,
    std::string value,
    std::string tone = "unknown",
    std::optional<double> numericValue = std::nullopt,
    std::optional<std::string> unit = std::nullopt
) {
    DashboardMetricSummary metric;
    metric.key = std::move(key);
    metric.label = std::move(label);
    metric.value = std::move(value);
    metric.unit = std::move(unit);
    metric.tone = std::move(tone);
    metric.numericValue = numericValue;
    card.metrics.push_back(std::move(metric));
}

std::string dashboardOverviewList(const std::vector<std::string>& parts) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) out += (i == 0 ? "" : i + 1 == parts.size() ? " and " : ", ") + parts[i];
    return out;
}

// As a sentence names it: "photos" in quotes, or its number where the name isn't known.
std::string dashboardOverviewVaultName(const unsigned int id, const std::string& name) {
    return name.empty() ? std::to_string(id) : "\"" + name + "\"";
}

std::string dashboardOverviewNameOf(const unsigned int id, const VaultNames& names, const std::string& otherwise = {}) {
    const auto it = names.find(id);
    return it == names.end() ? otherwise : it->second;
}

std::string dashboardOverviewVaultName(const unsigned int id, const VaultNames& names) {
    return dashboardOverviewVaultName(id, dashboardOverviewNameOf(id, names));
}

std::optional<std::string> dashboardOverviewText(const std::string& value) {
    return value.empty() ? std::nullopt : std::optional<std::string>(value);
}

// Every finding says why: `why` has the comparison that raised it, from the numbers `message` is worded with.
void dashboardOverviewAddIssue(
    DashboardCardSummary& card,
    std::string code,
    std::string severity,
    std::string message,
    health::Why why,
    std::optional<std::string> metricKey = std::nullopt
) {
    for (auto& evidence : why.evidence)
        if (!evidence.observedAt) evidence.observedAt = card.checkedAt > 0 ? card.checkedAt : dashboardOverviewUnixTimestamp();
    DashboardIssueSummary issue{
        .code = std::move(code),
        .severity = std::move(severity),
        .message = std::move(message),
        .href = card.href,
        .metricKey = std::move(metricKey),
        .why = std::move(why),
    };

    if (issue.severity == "error") card.errors.push_back(std::move(issue));
    else card.warnings.push_back(std::move(issue));
}

std::string dashboardOverviewTrendTone(const std::string& key) {
    if (key.find("error") != std::string::npos || key.find("queue") != std::string::npos) return "warning";
    if (key.find("cache_hit") != std::string::npos || key.find("hit_rate") != std::string::npos) return "healthy";
    if (key.find("pressure") != std::string::npos) return "info";
    return "info";
}

DashboardGraphSeries dashboardOverviewGraphSeriesFromTrend(const StatsTrendSeries& source,
                                                           const std::size_t maxPoints = kDashboardOverviewMaxPointsPerSeries) {
    DashboardGraphSeries series;
    series.key = source.key;
    series.label = source.label;
    series.unit = source.unit;
    series.tone = dashboardOverviewTrendTone(source.key);

    const auto start = source.points.size() > maxPoints ? source.points.size() - maxPoints : 0;
    series.points.reserve(source.points.size() - start);
    for (std::size_t i = start; i < source.points.size(); ++i) {
        series.points.push_back({
            .createdAt = source.points[i].createdAt,
            .value = source.points[i].value,
        });
    }

    return series;
}

bool dashboardOverviewTrendBelongsToCard(const std::string& cardId, const std::string& key) {
    if (cardId == "system.threadpools")
        return key == "threadpool_pressure" || key.rfind("threadpool_pool_pressure:", 0) == 0;
    if (cardId == "system.fuse")
        return key == "fuse_error_rate" || key == "fuse_ops_per_second" || key == "fuse_latency_avg_ms";
    // The FS metadata cache has no byte cap, so its occupancy series carries no information.
    if (cardId == "system.fs_cache") return key == "fs_cache_hit_rate";
    if (cardId == "system.http_cache") return key == "http_cache_hit_rate" || key == "http_cache_occupancy";
    if (cardId == "system.db")
        return key == "db_cache_hit_ratio" || key == "db_connection_pressure" || key == "db_size_bytes";
    if (cardId == "system.operations")
        return key == "operations_pending" || key == "operations_in_progress" || key == "operations_stalled";
    if (cardId == "system.trends")
        return key == "threadpool_pressure" || key == "fuse_error_rate" || key == "fuse_ops_per_second"
            || key == "fs_cache_hit_rate" || key == "http_cache_hit_rate" || key == "db_cache_hit_ratio"
            || key == "operations_pending" || key == "operations_in_progress" || key == "operations_stalled";
    return false;
}

int dashboardOverviewTrendPriority(const std::string& cardId, const std::string& key) {
    if (cardId == "system.threadpools") {
        if (key == "threadpool_pressure") return 0;
        if (key.rfind("threadpool_pool_pressure:", 0) == 0) return 1;
    }
    if (cardId == "system.fuse") {
        if (key == "fuse_error_rate") return 0;
        if (key == "fuse_ops_per_second") return 1;
        if (key == "fuse_latency_avg_ms") return 2;
    }
    if (cardId == "system.db") {
        if (key == "db_cache_hit_ratio") return 0;
        if (key == "db_connection_pressure") return 1;
        if (key == "db_size_bytes") return 2;
    }
    if (cardId == "system.operations") {
        if (key == "operations_pending") return 0;
        if (key == "operations_in_progress") return 1;
        if (key == "operations_stalled") return 2;
    }
    return 10;
}

void dashboardOverviewAttachTrendSeries(
    std::vector<DashboardCardSummary>& cards,
    const std::shared_ptr<StatsTrends>& trends
) {
    if (!trends) return;

    for (auto& card : cards) {
        if (card.variant != "visual" && card.variant != "graph" && card.id != "system.trends") continue;

        std::vector<const StatsTrendSeries*> selected;
        for (const auto& series : trends->series) {
            if (!dashboardOverviewTrendBelongsToCard(card.id, series.key)) continue;
            if (series.points.size() < 2) continue;
            selected.push_back(&series);
        }

        std::sort(selected.begin(), selected.end(), [&card](const auto* a, const auto* b) {
            const auto priorityA = dashboardOverviewTrendPriority(card.id, a->key);
            const auto priorityB = dashboardOverviewTrendPriority(card.id, b->key);
            if (priorityA != priorityB) return priorityA < priorityB;
            return a->key < b->key;
        });

        // The console draws at most three series per card; sending every pool's series made up most of the ~80 KB
        // overview (#160).
        const auto maxSeries = std::min<std::size_t>(selected.size(), kDashboardOverviewMaxSeriesPerCard);
        card.series.reserve(maxSeries);
        for (std::size_t i = 0; i < maxSeries; ++i) {
            card.series.push_back(dashboardOverviewGraphSeriesFromTrend(*selected[i]));
        }
    }
}

DashboardCardSummary dashboardOverviewBaseCard(const DashboardOverviewCardDescriptor& descriptor) {
    DashboardCardSummary card;
    card.id = descriptor.id;
    card.sectionId = descriptor.sectionId;
    card.title = descriptor.title;
    card.description = descriptor.description;
    card.href = descriptor.href;
    card.variant = descriptor.variant;
    card.size = descriptor.size;
    card.checkedAt = dashboardOverviewUnixTimestamp();
    return card;
}

DashboardCardSummary dashboardOverviewUnavailableCard(
    const DashboardOverviewCardDescriptor& descriptor,
    const std::string& reason
) {
    auto card = dashboardOverviewBaseCard(descriptor);
    card.available = false;
    card.severity = "unavailable";
    card.unavailableReason = reason;
    card.summary = reason;
    return card;
}

std::vector<DashboardOverviewSectionDescriptor> dashboardOverviewSectionDescriptors() {
    return {
        {"runtime", "Runtime", "Runtime services, worker pressure, and connected sessions.", "/health/runtime"},
        {"filesystem", "Filesystem", "FUSE activity and preview cache readiness.", "/health/filesystem"},
        {"storage", "Storage", "Backing providers, database health, and cleanup pressure.", "/health/storage"},
        {"operations", "Operations", "Queued work, active transfers, and stuck-operation pressure.", "/health/activity#operation-queue"},
        {"cost_control", "Cost Control", "S3 price budgets, projected spend, catalog health, and override activity.", "/cost"},
        {"trends", "Trends", "Historical samples for live telemetry surfaces.", "/health/activity#trends"},
    };
}

std::vector<DashboardOverviewCardDescriptor> dashboardOverviewCardDescriptors() {
    return {
        {"system.health", "runtime", "System Health", "Core runtime, protocol, dependency, FUSE, and shell readiness.", "/health/runtime#system-health", "hero", "3x2"},
        {"system.threadpools", "runtime", "Thread Pools", "Runtime worker pressure across FUSE, sync, thumbnails, HTTP, and stats.", "/health/runtime#thread-pools", "visual", "2x1"},
        {"system.connections", "runtime", "Connection Health", "Websocket session mix and unauthenticated buildup.", "/health/runtime#connections", "visual", "2x1"},
        {"system.fuse", "filesystem", "FUSE Filesystem", "Live filesystem operation volume, errors, latency, and open handles.", "/health/filesystem#fuse", "visual", "2x1"},
        {"system.fs_cache", "filesystem", "FS Cache", "Filesystem cache hit rate, usage, and churn.", "/health/filesystem#fs-cache", "visual", "2x1"},
        {"system.http_cache", "filesystem", "HTTP Preview Cache", "Preview cache hit rate, usage, and churn.", "/health/filesystem#http-cache", "visual", "2x1"},
        {"system.storage", "storage", "Storage Backend", "Local and S3 vault backend configuration and free-space posture.", "/health/storage#storage-backend", "visual", "2x1"},
        {"system.db", "storage", "Database Health", "Database connectivity, connection pressure, cache hit ratio, and table size.", "/health/storage#database", "visual", "2x1"},
        {"system.retention", "storage", "Retention / Cleanup", "Trash, audit, sync, share, and cache cleanup backlog.", "/health/storage#retention", "visual", "2x1"},
        {"system.operations", "operations", "Operation Queue", "Pending, active, failed, and stalled filesystem/share work.", "/health/activity#operation-queue", "visual", "2x2"},
        {"system.pricing_budget", "cost_control", "S3 Price Budget Overview", "Active S3 price budget policies, current spend, projected spend, and budget blocks.", "/cost#spend", "tiles", "2x1"},
        {"system.pricing_providers", "cost_control", "Provider Spend", "AWS S3 and Cloudflare R2 committed and projected budget pressure.", "/cost#spend", "tiles", "2x1"},
        {"system.pricing_vaults", "cost_control", "Vault Spend", "Top vault spend and projected overage pressure.", "/cost#spend", "tiles", "2x1"},
        {"system.pricing_alerts", "cost_control", "Budget Alerts", "Active budget warnings, critical events, and acknowledgement backlog.", "/cost#budget-alerts", "tiles", "2x1"},
        {"system.pricing_catalog", "cost_control", "Catalog Health", "Pricing catalog verification, stale catalog, and unsupported-provider events.", "/cost#budget-alerts", "tiles", "2x1"},
        {"system.pricing_overrides", "cost_control", "Recent Blocks and Overrides", "Blocked syncs and single-run override request decisions.", "/cost#overrides", "tiles", "2x1"},
        {"system.trends", "trends", "Trends", "Recently collected stats snapshot series.", "/health/activity#trends", "visual", "2x1"},
    };
}

DashboardCardSummary dashboardOverviewBuildSystemHealth(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto health = SystemHealth::snapshot();
    const auto status = health.overallStatusString();

    card.checkedAt = health.summary.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(status);
    if (status == "healthy" && health.shell.adminUidBound && !*health.shell.adminUidBound) {
        card.severity = "info";
        card.summary = "Core runtime is healthy. CLI shell admin binding is not configured.";
    } else {
        card.summary = card.severity == "healthy" ? "Runtime services and dependencies are healthy." : "Runtime health needs attention.";
    }

    dashboardOverviewAddMetric(card, "services", "Services", std::to_string(health.summary.servicesReady) + "/" + std::to_string(health.summary.servicesTotal), card.severity);
    dashboardOverviewAddMetric(card, "protocols", "Protocols", std::to_string(health.summary.protocolsReady) + "/" + std::to_string(health.summary.protocolsTotal), health.summary.protocolsReady == health.summary.protocolsTotal ? "healthy" : "warning");
    dashboardOverviewAddMetric(card, "deps", "Deps", std::to_string(health.summary.depsReady) + "/" + std::to_string(health.summary.depsTotal), health.summary.depsReady == health.summary.depsTotal ? "healthy" : "warning");
    dashboardOverviewAddMetric(
        card,
        "shell_admin_uid",
        "CLI Shell",
        !health.shell.adminUidBound ? "unknown" : *health.shell.adminUidBound ? "bound" : "setup",
        !health.shell.adminUidBound ? "unknown" : *health.shell.adminUidBound ? "healthy" : "info"
    );

    card.unchecked = health.unchecked;
    for (auto& concern : systemHealthConcerns(health))
        dashboardOverviewAddIssue(card, concern.code, concern.severity, concern.message, std::move(concern.why));

    return card;
}

DashboardCardSummary dashboardOverviewBuildThreadPools(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = ThreadPoolManagerSnapshot::snapshot();
    card.checkedAt = stats.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats.overallStatus);
    card.summary = stats.overallStatus == "healthy" ? "Runtime workers are available." : "Runtime worker pressure needs attention.";

    const auto poolCount = static_cast<std::uint64_t>(stats.pools.size());
    std::uint64_t stoppedPoolCount = 0;
    std::uint64_t degradedPoolCount = 0;
    for (const auto& pool : stats.pools) {
        if (pool.stopped) ++stoppedPoolCount;
        if (pool.status != "healthy" && pool.status != "idle" && pool.status != "normal" && pool.status != "ready") ++degradedPoolCount;
    }
    const auto nonBusyWorkers = static_cast<std::uint64_t>(stats.totalIdleWorkerCount);
    const auto busyWorkers =
        stats.totalWorkerCount > nonBusyWorkers ? static_cast<std::uint64_t>(stats.totalWorkerCount) - nonBusyWorkers : 0;

    dashboardOverviewAddMetric(card, "workers", "Workers", dashboardOverviewFormatCount(stats.totalWorkerCount), card.severity, static_cast<double>(stats.totalWorkerCount));
    dashboardOverviewAddMetric(card, "queue", "Queue", dashboardOverviewFormatCount(stats.totalQueueDepth), stats.totalQueueDepth == 0 ? "healthy" : "warning", static_cast<double>(stats.totalQueueDepth));
    dashboardOverviewAddMetric(card, "pressure", "Max Pressure", dashboardOverviewFormatRatio(stats.maxPressureRatio), card.severity, stats.maxPressureRatio);
    dashboardOverviewAddMetric(card, "pools", "Pools", dashboardOverviewFormatCount(poolCount), "info", static_cast<double>(poolCount));
    dashboardOverviewAddMetric(card, "busy", "Busy", dashboardOverviewFormatCount(busyWorkers), busyWorkers == 0 ? "healthy" : "info", static_cast<double>(busyWorkers));
    dashboardOverviewAddMetric(card, "idle", "Idle", dashboardOverviewFormatCount(stats.totalIdleWorkerCount), "info", static_cast<double>(stats.totalIdleWorkerCount));
    dashboardOverviewAddMetric(card, "pressured", "Pressured", dashboardOverviewFormatCount(stats.pressuredPoolCount), stats.pressuredPoolCount == 0 ? "healthy" : "warning", static_cast<double>(stats.pressuredPoolCount));
    dashboardOverviewAddMetric(card, "saturated", "Saturated", dashboardOverviewFormatCount(stats.saturatedPoolCount), stats.saturatedPoolCount == 0 ? "healthy" : "error", static_cast<double>(stats.saturatedPoolCount));
    dashboardOverviewAddMetric(card, "stopped", "Stopped", dashboardOverviewFormatCount(stoppedPoolCount), stoppedPoolCount == 0 ? "healthy" : "error", static_cast<double>(stoppedPoolCount));
    dashboardOverviewAddMetric(card, "degraded", "Degraded", dashboardOverviewFormatCount(degradedPoolCount), degradedPoolCount == 0 ? "healthy" : "warning", static_cast<double>(degradedPoolCount));

    addThreadPoolFinding(card, stats);

    return card;
}

DashboardCardSummary dashboardOverviewBuildConnections(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = ConnectionStats::snapshot();
    card.checkedAt = stats.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats.status);
    card.summary = stats.status == "healthy" ? "Connected sessions look normal." : "Connection mix needs attention.";
    const auto deviceIt = stats.sessionsByMode.find("device");
    const std::uint64_t deviceSessions = deviceIt == stats.sessionsByMode.end() ? 0 : deviceIt->second;

    dashboardOverviewAddMetric(card, "sessions", "Sessions", dashboardOverviewFormatCount(stats.activeWsSessionsTotal), card.severity, static_cast<double>(stats.activeWsSessionsTotal));
    dashboardOverviewAddMetric(card, "human", "Human", dashboardOverviewFormatCount(stats.activeHumanSessions), "info", static_cast<double>(stats.activeHumanSessions));
    dashboardOverviewAddMetric(card, "share", "Share", dashboardOverviewFormatCount(stats.activeShareSessions), "info", static_cast<double>(stats.activeShareSessions));
    dashboardOverviewAddMetric(card, "device", "Device", dashboardOverviewFormatCount(deviceSessions), "info", static_cast<double>(deviceSessions));
    dashboardOverviewAddMetric(card, "share_pending", "Share Pending", dashboardOverviewFormatCount(stats.activeSharePendingSessions), stats.activeSharePendingSessions == 0 ? "healthy" : "warning", static_cast<double>(stats.activeSharePendingSessions));
    dashboardOverviewAddMetric(card, "unauthenticated", "Unauth", dashboardOverviewFormatCount(stats.activeUnauthenticatedSessions), "info", static_cast<double>(stats.activeUnauthenticatedSessions));
    dashboardOverviewAddMetric(card, "oldest_session", "Oldest", dashboardOverviewFormatOptionalDuration(stats.oldestSessionAgeSeconds), "info", dashboardOverviewOptionalDouble(stats.oldestSessionAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "oldest_unauth", "Oldest Unauth", dashboardOverviewFormatOptionalDuration(stats.oldestUnauthenticatedSessionAgeSeconds), "info", dashboardOverviewOptionalDouble(stats.oldestUnauthenticatedSessionAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "idle_timeout", "Idle Timeout", dashboardOverviewFormatDuration(stats.idleTimeoutMinutes * 60), "info", static_cast<double>(stats.idleTimeoutMinutes * 60), "seconds");
    dashboardOverviewAddMetric(card, "unauth_timeout", "Unauth Timeout", dashboardOverviewFormatDuration(stats.unauthenticatedTimeoutSeconds), "info", static_cast<double>(stats.unauthenticatedTimeoutSeconds), "seconds");
    dashboardOverviewAddMetric(card, "sweep_interval", "Sweep", dashboardOverviewFormatDuration(stats.sweepIntervalSeconds), "info", static_cast<double>(stats.sweepIntervalSeconds), "seconds");
    dashboardOverviewAddMetric(card, "opened_24h", "Opened 24h", stats.connectionsOpened24h ? dashboardOverviewFormatCount(*stats.connectionsOpened24h) : "unknown", "info", dashboardOverviewOptionalDouble(stats.connectionsOpened24h));
    dashboardOverviewAddMetric(card, "closed_24h", "Closed 24h", stats.connectionsClosed24h ? dashboardOverviewFormatCount(*stats.connectionsClosed24h) : "unknown", "info", dashboardOverviewOptionalDouble(stats.connectionsClosed24h));
    dashboardOverviewAddMetric(card, "errors_24h", "Errors 24h", stats.connectionErrors24h ? dashboardOverviewFormatCount(*stats.connectionErrors24h) : "unknown", dashboard_tone::zeroIsHealthy(stats.connectionErrors24h), dashboardOverviewOptionalDouble(stats.connectionErrors24h));
    dashboardOverviewAddMetric(card, "swept_24h", "Swept 24h", stats.sessionsSwept24h ? dashboardOverviewFormatCount(*stats.sessionsSwept24h) : "unknown", "info", dashboardOverviewOptionalDouble(stats.sessionsSwept24h));

    // No finding for unauthenticated sessions merely being open (every connection starts that way, and the
    // lifecycle sweep closes the ones that never sign in): only for a pile of them.
    if (stats.status == "critical") {
        dashboardOverviewAddIssue(card, "system.connections.unauthenticated_critical", "error", std::to_string(stats.activeUnauthenticatedSessions) + " connections are open that never signed in.",
            {.evidence = {{.rule = "connections.unauthenticated", .label = "Connections that never signed in", .metricKey = "unauthenticated",
                           .value = static_cast<double>(stats.activeUnauthenticatedSessions), .comparison = "gte",
                           .threshold = static_cast<double>(ConnectionStats::kUnauthenticatedFlood)}}}, "unauthenticated");
    } else if (stats.status == "unknown") {
        dashboardOverviewAddIssue(card, "system.connections.unknown", "warning", "Session manager state is unavailable.",
            {.evidence = {health::unmeasured("connections.known", "Connections could be counted")},
             .subjects = {{.kind = "component", .id = "sessions", .reason = "not_started"}}});
    }

    return card;
}

DashboardCardSummary dashboardOverviewBuildFuse(const DashboardOverviewCardDescriptor& descriptor) {
    const auto statsPtr = runtime::Deps::get().fuseStats;
    if (!statsPtr) return dashboardOverviewUnavailableCard(descriptor, "FUSE stats are not initialized.");

    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = statsPtr->snapshot();
    card.checkedAt = stats.checkedAt;

    const auto errors = fuseErrorSeverity(stats);
    if (errors != "healthy") card.severity = errors;
    else if (stats.totalOps == 0 || stats.totalErrors > 0) card.severity = "info";
    else card.severity = "healthy";

    card.summary = stats.totalOps == 0 ? "No FUSE traffic has been observed yet." : "FUSE operation telemetry is live.";
    std::uint64_t activeOpTypes = 0;
    double avgLatencyMs = 0.0;
    double maxLatencyMs = 0.0;
    std::uint64_t totalLatencyUs = 0;
    for (const auto& op : stats.ops) {
        if (op.count > 0) ++activeOpTypes;
        totalLatencyUs += op.totalUs;
        maxLatencyMs = std::max(maxLatencyMs, op.maxMs);
    }
    if (stats.totalOps > 0) avgLatencyMs = (static_cast<double>(totalLatencyUs) / 1000.0) / static_cast<double>(stats.totalOps);

    dashboardOverviewAddMetric(card, "ops", "Ops", dashboardOverviewFormatCount(stats.totalOps), card.severity, static_cast<double>(stats.totalOps));
    dashboardOverviewAddMetric(card, "successes", "Success Ops", dashboardOverviewFormatCount(stats.totalSuccesses), "healthy", static_cast<double>(stats.totalSuccesses));
    dashboardOverviewAddMetric(card, "alertable_error_rate", "Alertable Errors 1h", stats.alertableErrorRate60m ? dashboardOverviewFormatPercent(*stats.alertableErrorRate60m) : "too few operations", stats.alertableErrorRate60m ? errors : "info", stats.alertableErrorRate60m);
    dashboardOverviewAddMetric(card, "alertable_errors", "Alertable Ops 1h", dashboardOverviewFormatCount(stats.alertableErrors60m), stats.alertableErrors60m == 0 ? "healthy" : errors == "healthy" ? "info" : errors, static_cast<double>(stats.alertableErrors60m));
    dashboardOverviewAddMetric(card, "error_rate", "Raw Errors", dashboardOverviewFormatPercent(stats.errorRate), stats.totalErrors == 0 ? "healthy" : "info", stats.errorRate);
    dashboardOverviewAddMetric(card, "total_errors", "Raw Error Ops", dashboardOverviewFormatCount(stats.totalErrors), stats.totalErrors == 0 ? "healthy" : "info", static_cast<double>(stats.totalErrors));
    dashboardOverviewAddMetric(card, "expected_errors", "Expected Ops", dashboardOverviewFormatCount(stats.expectedErrors), stats.expectedErrors == 0 ? "healthy" : "info", static_cast<double>(stats.expectedErrors));
    dashboardOverviewAddMetric(card, "open_handles", "Open Handles", dashboardOverviewFormatCount(stats.openHandlesCurrent), "info", static_cast<double>(stats.openHandlesCurrent));
    dashboardOverviewAddMetric(card, "open_peak", "Peak Handles", dashboardOverviewFormatCount(stats.openHandlesPeak), "info", static_cast<double>(stats.openHandlesPeak));
    dashboardOverviewAddMetric(card, "read_bytes", "Read", units::sizeText(stats.readBytes), "info", static_cast<double>(stats.readBytes), "bytes");
    dashboardOverviewAddMetric(card, "write_bytes", "Write", units::sizeText(stats.writeBytes), "info", static_cast<double>(stats.writeBytes), "bytes");
    dashboardOverviewAddMetric(card, "avg_latency", "Avg Latency", dashboardOverviewFormatMillis(avgLatencyMs), avgLatencyMs > 100.0 ? "warning" : "info", avgLatencyMs, "ms");
    dashboardOverviewAddMetric(card, "max_latency", "Max Latency", dashboardOverviewFormatMillis(maxLatencyMs), maxLatencyMs > 500.0 ? "warning" : "info", maxLatencyMs, "ms");
    dashboardOverviewAddMetric(card, "op_types", "Op Types", dashboardOverviewFormatCount(activeOpTypes), "info", static_cast<double>(activeOpTypes));
    dashboardOverviewAddMetric(card, "errno_types", "Errno Types", dashboardOverviewFormatCount(stats.topErrors.size()), dashboard_tone::fuseErrnoTypes(stats.topErrors.size(), stats.alertableErrnoTypes, card.severity), static_cast<double>(stats.topErrors.size()));

    addFuseErrorFinding(card, stats);

    return card;
}

DashboardCardSummary dashboardOverviewBuildCache(const DashboardOverviewCardDescriptor& descriptor, const CacheStatsSnapshot& stats, const std::uint64_t checkedAt) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto requests = stats.hits + stats.misses;
    const auto hitRate = CacheStats::hit_rate(stats);
    // No capacity means the cache has no byte cap (the FS metadata cache) or none was reported: occupancy, free and
    // capacity are unknown then, never 0% of 0 B (#160).
    const auto bounded = stats.capacity_bytes > 0;
    const auto occupancy = bounded
        ? std::optional<double>(static_cast<double>(stats.used_bytes) / static_cast<double>(stats.capacity_bytes))
        : std::nullopt;
    const auto freeBytes = bounded ? std::optional<double>(static_cast<double>(CacheStats::free_bytes(stats))) : std::nullopt;
    const auto capacityBytes = bounded ? std::optional<double>(static_cast<double>(stats.capacity_bytes)) : std::nullopt;
    const auto avgOpMs = CacheStats::avg_op_ms(stats);
    const auto maxOpMs = CacheStats::max_op_ms(stats);
    card.checkedAt = checkedAt;
    card.severity = requests == 0 ? "info" : "healthy";
    card.summary = requests == 0 ? "No cache traffic has been observed yet." : "Cache telemetry is live.";

    dashboardOverviewAddMetric(card, "hit_rate", "Hit Rate", dashboardOverviewFormatPercent(hitRate), card.severity, hitRate);
    dashboardOverviewAddMetric(card, "occupancy", "Occupancy", occupancy ? dashboardOverviewFormatPercent(*occupancy) : "unknown", !occupancy ? "unknown" : *occupancy > 0.90 ? "warning" : "info", occupancy);
    dashboardOverviewAddMetric(card, "used", "Used", units::sizeText(stats.used_bytes), "info", static_cast<double>(stats.used_bytes), "bytes");
    dashboardOverviewAddMetric(card, "free", "Free", bounded ? units::sizeText(CacheStats::free_bytes(stats)) : "unknown", bounded ? "info" : "unknown", freeBytes, "bytes");
    dashboardOverviewAddMetric(card, "capacity", "Capacity", bounded ? units::sizeText(stats.capacity_bytes) : "unknown", bounded ? "info" : "unknown", capacityBytes, "bytes");
    dashboardOverviewAddMetric(card, "requests", "Requests", dashboardOverviewFormatCount(requests), card.severity, static_cast<double>(requests));
    dashboardOverviewAddMetric(card, "hits", "Hits", dashboardOverviewFormatCount(stats.hits), "healthy", static_cast<double>(stats.hits));
    dashboardOverviewAddMetric(card, "misses", "Misses", dashboardOverviewFormatCount(stats.misses), stats.misses == 0 ? "healthy" : "info", static_cast<double>(stats.misses));
    dashboardOverviewAddMetric(card, "inserts", "Inserts", dashboardOverviewFormatCount(stats.inserts), "info", static_cast<double>(stats.inserts));
    dashboardOverviewAddMetric(card, "evictions", "Evictions", dashboardOverviewFormatCount(stats.evictions), stats.evictions == 0 ? "healthy" : "info", static_cast<double>(stats.evictions));
    dashboardOverviewAddMetric(card, "invalidations", "Invalidations", dashboardOverviewFormatCount(stats.invalidations), stats.invalidations == 0 ? "healthy" : "info", static_cast<double>(stats.invalidations));
    dashboardOverviewAddMetric(card, "read_bytes", "Read", units::sizeText(stats.bytes_read), "info", static_cast<double>(stats.bytes_read), "bytes");
    dashboardOverviewAddMetric(card, "write_bytes", "Written", units::sizeText(stats.bytes_written), "info", static_cast<double>(stats.bytes_written), "bytes");
    dashboardOverviewAddMetric(card, "work_ops", "Work Ops", dashboardOverviewFormatCount(stats.op_count), "info", static_cast<double>(stats.op_count));
    dashboardOverviewAddMetric(card, "avg_op", "Avg Work", dashboardOverviewFormatMillis(avgOpMs), avgOpMs > 100.0 ? "warning" : "info", avgOpMs, "ms");
    dashboardOverviewAddMetric(card, "max_op", "Max Work", dashboardOverviewFormatMillis(maxOpMs), maxOpMs > 500.0 ? "warning" : "info", maxOpMs, "ms");

    return card;
}

DashboardCardSummary dashboardOverviewBuildFsCache(const DashboardOverviewCardDescriptor& descriptor) {
    const auto cache = runtime::Deps::get().fsCache;
    if (!cache) return dashboardOverviewUnavailableCard(descriptor, "Filesystem cache registry is not initialized.");

    const auto stats = cache->stats();
    if (!stats) return dashboardOverviewUnavailableCard(descriptor, "Filesystem cache stats are unavailable.");

    return dashboardOverviewBuildCache(descriptor, *stats, dashboardOverviewUnixTimestamp());
}

DashboardCardSummary dashboardOverviewBuildHttpCache(const DashboardOverviewCardDescriptor& descriptor) {
    const auto cache = runtime::Deps::get().httpCacheStats;
    if (!cache) return dashboardOverviewUnavailableCard(descriptor, "HTTP preview cache stats are not initialized.");
    return dashboardOverviewBuildCache(descriptor, cache->snapshot(), dashboardOverviewUnixTimestamp());
}

DashboardCardSummary dashboardOverviewBuildStorage(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = StorageBackendStats::snapshot();
    card.checkedAt = stats.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats.overallStatus);
    card.summary = stats.overallStatus == "healthy" ? "Storage backends are healthy." : "Storage backend posture needs attention.";

    const auto problemVaultCount = stats.inactiveVaultCount + stats.degradedVaultCount + stats.errorVaultCount;
    const auto healthyVaultCount = stats.vaultCountTotal > problemVaultCount ? stats.vaultCountTotal - problemVaultCount : 0;
    const auto providerCount = (stats.localVaultCount > 0 ? 1 : 0) + (stats.s3VaultCount > 0 ? 1 : 0);

    dashboardOverviewAddMetric(card, "vaults", "Vaults", dashboardOverviewFormatCount(stats.vaultCountTotal), card.severity, static_cast<double>(stats.vaultCountTotal));
    dashboardOverviewAddMetric(card, "healthy", "Healthy", dashboardOverviewFormatCount(healthyVaultCount), "healthy", static_cast<double>(healthyVaultCount));
    dashboardOverviewAddMetric(card, "problem", "Problem", dashboardOverviewFormatCount(problemVaultCount), problemVaultCount == 0 ? "healthy" : "warning", static_cast<double>(problemVaultCount));
    dashboardOverviewAddMetric(card, "active", "Active", dashboardOverviewFormatCount(stats.activeVaultCount), "healthy", static_cast<double>(stats.activeVaultCount));
    dashboardOverviewAddMetric(card, "inactive", "Inactive", dashboardOverviewFormatCount(stats.inactiveVaultCount), stats.inactiveVaultCount == 0 ? "healthy" : "warning", static_cast<double>(stats.inactiveVaultCount));
    dashboardOverviewAddMetric(card, "local", "Local", dashboardOverviewFormatCount(stats.localVaultCount), "info", static_cast<double>(stats.localVaultCount));
    dashboardOverviewAddMetric(card, "s3", "S3", dashboardOverviewFormatCount(stats.s3VaultCount), "info", static_cast<double>(stats.s3VaultCount));
    dashboardOverviewAddMetric(card, "providers", "Providers", dashboardOverviewFormatCount(providerCount), "info", static_cast<double>(providerCount));
    dashboardOverviewAddMetric(card, "degraded", "Degraded", dashboardOverviewFormatCount(stats.degradedVaultCount), stats.degradedVaultCount == 0 ? "healthy" : "warning", static_cast<double>(stats.degradedVaultCount));
    dashboardOverviewAddMetric(card, "backend_errors", "Errors", dashboardOverviewFormatCount(stats.errorVaultCount), stats.errorVaultCount == 0 ? "healthy" : "error", static_cast<double>(stats.errorVaultCount));

    const auto names = vh::db::query::vault::Vault::names();
    addVaultBackendFindings(card, stats, names);
    addOpaqueVaultFigures(card, stats);
    const auto syncs = SyncTroubles::now();
    addSyncFailingFinding(card, syncs.failing, names);
    addSyncStallingFinding(card, syncs.stalling, names);
    addSyncStandsStillFinding(card, vh::diag::rules::standingStill(), names);
    addBucketAheadFinding(card, vh::db::query::vault::RemoteAhead::waiting(), names);
    addOpaqueCopyBehindFinding(card, vh::db::query::mirror::OpaqueLinkPublish::behindSince(
                                         static_cast<std::time_t>(dashboardOverviewUnixTimestamp()) -
                                         static_cast<std::time_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                                      kOpaqueCopyBehindAfter).count())), names);
    addOpaqueCopyRemovedFinding(card, vh::db::query::mirror::OpaqueLinks::removedByHost(), names);
    addAwsFindings(card, vh::aws::overview());
    addLocalLimitFinding(card, vh::db::query::fs::LocalSpace::unmet(), names);
    addFilesLostFinding(card, vh::db::query::fs::LocalSpace::lost(), names);
    addCloudStaysFinding(card, vh::vault::local_space::Mover::instance()->stuck(), names);
    using BucketRule = vh::db::query::sync::BucketRule;
    addBucketFindings(card, BucketRule::stoppedVaults(), BucketRule::held(), BucketRule::toldUnsent(), BucketRule::joinedVaults(),
                      names);
    addOutsideChangesFinding(card, vh::sync::outside::pressing(), names);
    addLowDiskFinding(card, vh::trash::diskState());

    return card;
}

DashboardCardSummary dashboardOverviewBuildDb(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::db::query::stats::DbStats::snapshot();
    if (!stats) return dashboardOverviewUnavailableCard(descriptor, "Database stats are unavailable.");
    fillDatabaseCard(card, *stats);
    return card;
}

DashboardCardSummary dashboardOverviewBuildRetention(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::db::query::stats::RetentionStats::snapshot();
    if (!stats) return dashboardOverviewUnavailableCard(descriptor, "Retention stats are unavailable.");

    card.checkedAt = stats->checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats->cleanupStatus);
    card.summary = stats->cleanupStatus == "healthy" ? "Cleanup pressure is under control." : "Cleanup backlog needs attention.";

    dashboardOverviewAddMetric(card, "trash", "Trash", dashboardOverviewFormatCount(stats->trashedFilesCount), "info", static_cast<double>(stats->trashedFilesCount));
    dashboardOverviewAddMetric(card, "overdue", "Overdue", dashboardOverviewFormatCount(stats->trashedFilesPastRetentionCount), stats->trashedFilesPastRetentionCount == 0 ? "healthy" : "warning", static_cast<double>(stats->trashedFilesPastRetentionCount));
    dashboardOverviewAddMetric(card, "trash_bytes", "Trash Bytes", units::sizeText(stats->trashedBytesTotal), "info", static_cast<double>(stats->trashedBytesTotal), "bytes");
    dashboardOverviewAddMetric(card, "overdue_bytes", "Overdue Bytes", units::sizeText(stats->trashedBytesPastRetention), stats->trashedBytesPastRetention == 0 ? "healthy" : "warning", static_cast<double>(stats->trashedBytesPastRetention), "bytes");
    dashboardOverviewAddMetric(card, "oldest_trash", "Oldest Trash", dashboardOverviewFormatOptionalDuration(stats->oldestTrashedAgeSeconds), stats->oldestTrashedAgeSeconds ? "info" : "healthy", dashboardOverviewOptionalDouble(stats->oldestTrashedAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "sync_events", "Sync Events", dashboardOverviewFormatCount(stats->syncEventsTotal), "info", static_cast<double>(stats->syncEventsTotal));
    dashboardOverviewAddMetric(card, "sync_backlog", "Sync Backlog", dashboardOverviewFormatCount(stats->syncEventsPastRetentionCount), stats->syncEventsPastRetentionCount == 0 ? "healthy" : "warning", static_cast<double>(stats->syncEventsPastRetentionCount));
    dashboardOverviewAddMetric(card, "audit_events", "Audit Events", dashboardOverviewFormatCount(stats->auditLogEntriesTotal), "info", static_cast<double>(stats->auditLogEntriesTotal));
    dashboardOverviewAddMetric(card, "audit_backlog", "Audit Backlog", dashboardOverviewFormatCount(stats->auditLogEntriesPastRetentionCount), stats->auditLogEntriesPastRetentionCount == 0 ? "healthy" : "warning", static_cast<double>(stats->auditLogEntriesPastRetentionCount));
    dashboardOverviewAddMetric(card, "share_events", "Share Events", dashboardOverviewFormatCount(stats->shareAccessEventsTotal), "info", static_cast<double>(stats->shareAccessEventsTotal));
    dashboardOverviewAddMetric(card, "cache_entries", "Cache Entries", dashboardOverviewFormatCount(stats->cacheEntriesTotal), "info", static_cast<double>(stats->cacheEntriesTotal));
    dashboardOverviewAddMetric(card, "cache_expired", "Expired Cache", dashboardOverviewFormatCount(stats->cacheEntriesExpired), stats->cacheEntriesExpired == 0 ? "healthy" : "warning", static_cast<double>(stats->cacheEntriesExpired));
    dashboardOverviewAddMetric(card, "cache_candidates", "Evictable", dashboardOverviewFormatCount(stats->cacheEvictionCandidates), stats->cacheEvictionCandidates == 0 ? "healthy" : "info", static_cast<double>(stats->cacheEvictionCandidates));
    dashboardOverviewAddMetric(card, "cache_bytes", "Cache", units::sizeText(stats->cacheBytesTotal), "info", static_cast<double>(stats->cacheBytesTotal), "bytes");
    dashboardOverviewAddMetric(card, "trash_retention", "Trash Retention", dashboardOverviewFormatDuration(stats->trashKeepSeconds), "info", static_cast<double>(stats->trashRetentionDays * 86400), "seconds");
    dashboardOverviewAddMetric(card, "cache_expiry", "Cache Expiry", dashboardOverviewFormatDuration(stats->cacheExpiryDays * 86400), "info", static_cast<double>(stats->cacheExpiryDays * 86400), "seconds");

    addRetentionFinding(card, *stats);

    return card;
}

DashboardCardSummary dashboardOverviewBuildOperations(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::db::query::stats::OperationStats::snapshot();
    if (!stats) return dashboardOverviewUnavailableCard(descriptor, "Operation queue stats are unavailable.");

    fillOperationsCard(card, *stats, stats->stalledNow.empty() ? VaultNames{} : vh::db::query::vault::Vault::names());
    return card;
}

DashboardCardSummary dashboardOverviewBuildTrends(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::db::query::stats::Snapshot::systemTrends(168);
    if (!stats) return dashboardOverviewUnavailableCard(descriptor, "Trend snapshots are unavailable.");

    card.checkedAt = stats->checkedAt;
    const auto seriesCount = stats->series.size();
    std::uint64_t pointCount = 0;
    std::uint64_t latestSampleAt = 0;
    std::uint64_t threadpoolSeriesCount = 0;
    std::uint64_t fuseSeriesCount = 0;
    std::uint64_t cacheSeriesCount = 0;
    std::uint64_t dbSeriesCount = 0;
    std::uint64_t operationSeriesCount = 0;
    for (const auto& series : stats->series) {
        pointCount += series.points.size();
        for (const auto& point : series.points) latestSampleAt = std::max(latestSampleAt, point.createdAt);
        if (dashboardOverviewTrendBelongsToCard("system.threadpools", series.key)) ++threadpoolSeriesCount;
        if (dashboardOverviewTrendBelongsToCard("system.fuse", series.key)) ++fuseSeriesCount;
        if (dashboardOverviewTrendBelongsToCard("system.fs_cache", series.key) || dashboardOverviewTrendBelongsToCard("system.http_cache", series.key)) ++cacheSeriesCount;
        if (dashboardOverviewTrendBelongsToCard("system.db", series.key)) ++dbSeriesCount;
        if (dashboardOverviewTrendBelongsToCard("system.operations", series.key)) ++operationSeriesCount;
    }

    card.severity = pointCount == 0 ? "info" : "healthy";
    card.summary = pointCount == 0 ? "No historical trend samples are available yet." : "Historical trend samples are available.";
    dashboardOverviewAddMetric(card, "window", "Window", std::to_string(stats->windowHours) + "h", "info");
    if (latestSampleAt > 0) {
        const auto now = dashboardOverviewUnixTimestamp();
        const auto latestAge = now > latestSampleAt ? now - latestSampleAt : 0;
        dashboardOverviewAddMetric(card, "latest_sample_age", "Latest", dashboardOverviewFormatDuration(latestAge), latestAge <= 3600 ? "healthy" : "info", static_cast<double>(latestAge), "seconds");
        dashboardOverviewAddMetric(card, "coverage", "Coverage", dashboardOverviewFormatCount(seriesCount) + " series", card.severity, static_cast<double>(seriesCount));
    } else {
        dashboardOverviewAddMetric(card, "latest_sample_age", "Latest", "none", "info");
        dashboardOverviewAddMetric(card, "coverage", "Coverage", "no data", "info", 0.0);
    }
    dashboardOverviewAddMetric(card, "series", "Series", dashboardOverviewFormatCount(seriesCount), card.severity, static_cast<double>(seriesCount));
    dashboardOverviewAddMetric(card, "points", "Points", dashboardOverviewFormatCount(pointCount), card.severity, static_cast<double>(pointCount));
    dashboardOverviewAddMetric(card, "threadpool_series", "Threadpool", dashboardOverviewFormatCount(threadpoolSeriesCount), "info", static_cast<double>(threadpoolSeriesCount));
    dashboardOverviewAddMetric(card, "fuse_series", "FUSE", dashboardOverviewFormatCount(fuseSeriesCount), "info", static_cast<double>(fuseSeriesCount));
    dashboardOverviewAddMetric(card, "cache_series", "Cache", dashboardOverviewFormatCount(cacheSeriesCount), "info", static_cast<double>(cacheSeriesCount));
    dashboardOverviewAddMetric(card, "db_series", "DB", dashboardOverviewFormatCount(dbSeriesCount), "info", static_cast<double>(dbSeriesCount));
    dashboardOverviewAddMetric(card, "operation_series", "Operations", dashboardOverviewFormatCount(operationSeriesCount), "info", static_cast<double>(operationSeriesCount));

    return card;
}

double dashboardOverviewBudgetNumber(const std::string& amount) {
    try {
        return std::stod(amount.empty() ? "0" : amount);
    } catch (...) {
        return 0.0;
    }
}

std::optional<double> dashboardOverviewBudgetAmount(const std::optional<std::string>& amount) {
    if (!amount || amount->empty()) return std::nullopt;
    try {
        return std::stod(*amount);
    } catch (...) {
        return std::nullopt;
    }
}

// Cents, or enough significant digits to be honest about a sub-cent amount (the console formats the same way).
std::string dashboardOverviewFormatMoney(const double amount, const std::string& currency) {
    const auto magnitude = std::fabs(amount);
    int digits = 2;
    if (magnitude > 0.0 && magnitude < 0.01)
        digits = std::min(8, std::max(2, static_cast<int>(-std::floor(std::log10(magnitude))) + 2));
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.*f %s", digits, amount, currency.c_str());
    return buffer;
}

// Money carries numeric_value plus the ISO currency as its unit (#160). An amount that was not measured (no monthly
// budget window, no projection yet) is "unknown" with a null numeric_value, never a fake zero.
void dashboardOverviewAddMoneyMetric(
    DashboardCardSummary& card,
    std::string key,
    std::string label,
    const std::optional<double> amount,
    const std::string& currency,
    std::string tone
) {
    const auto code = currency.empty() ? std::string{"USD"} : currency;
    dashboardOverviewAddMetric(
        card,
        std::move(key),
        std::move(label),
        amount ? dashboardOverviewFormatMoney(*amount, code) : "unknown",
        amount ? std::move(tone) : "unknown",
        amount,
        code
    );
}

// Budgets are told on several cards, and each problem is one finding, on one of them: blocked syncs and warnings on the
// budget card, critical alerts on the alerts card, waiting overrides on theirs. A card's severity is that of its own.
std::string dashboardOverviewBudgetSeverity(const vh::storage::s3::pricing::PriceBudgetDashboardStats& stats) {
    return stats.active_policies > 0 ? "healthy" : "info";
}

// What the alerts of one severity are about: a vault, else a provider, else every budget.
std::vector<health::Subject> dashboardOverviewBudgetSubjects(const vh::storage::s3::pricing::PriceBudgetDashboardStats& stats,
                                                             const std::string& severity) {
    std::vector<health::Subject> out;
    const auto names = vh::db::query::vault::Vault::names();
    for (const auto& n : stats.active_notifications) {
        if (n.severity != severity || n.acknowledged_at || out.size() == 8) continue;
        if (n.vault_id) out.push_back(health::vaultSubject(*n.vault_id, n.type, dashboardOverviewText(n.title),
                                                          dashboardOverviewNameOf(*n.vault_id, names)));
        else out.push_back({.kind = n.provider_key ? "provider" : "budget", .id = n.provider_key.value_or(""), .reason = n.type,
                            .detail = dashboardOverviewText(n.title)});
    }
    return out;
}

DashboardCardSummary dashboardOverviewBuildPricingBudget(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    card.severity = stats.blocked_syncs_24h > 0 ? "error" : stats.warning_notifications > 0 ? "warning" : dashboardOverviewBudgetSeverity(stats);
    card.summary = stats.active_policies == 0
        ? "No S3 price budget policies are active."
        : "S3 price budget guardrails are configured.";

    dashboardOverviewAddMetric(card, "active_policies", "Policies", dashboardOverviewFormatCount(stats.active_policies), stats.active_policies == 0 ? "info" : "healthy", stats.active_policies);
    dashboardOverviewAddMetric(card, "blocked_syncs", "Blocked 24h", dashboardOverviewFormatCount(stats.blocked_syncs_24h), stats.blocked_syncs_24h == 0 ? "healthy" : "error", stats.blocked_syncs_24h);
    dashboardOverviewAddMetric(card, "warnings", "Warnings", dashboardOverviewFormatCount(stats.warning_notifications), stats.warning_notifications == 0 ? "healthy" : "warning", stats.warning_notifications);
    dashboardOverviewAddMetric(card, "critical", "Critical", dashboardOverviewFormatCount(stats.critical_notifications), stats.critical_notifications == 0 ? "healthy" : "error", stats.critical_notifications);
    dashboardOverviewAddMoneyMetric(card, "monthly_spend", "Month", dashboardOverviewBudgetAmount(stats.current_monthly_spend), stats.currency, "info");
    dashboardOverviewAddMoneyMetric(card, "projected_monthly", "Projected", dashboardOverviewBudgetAmount(stats.projected_monthly_spend), stats.currency, stats.critical_notifications ? "error" : "info");
    dashboardOverviewAddMetric(card, "pending_overrides", "Overrides", dashboardOverviewFormatCount(stats.pending_overrides), stats.pending_overrides == 0 ? "healthy" : "warning", stats.pending_overrides);

    if (stats.blocked_syncs_24h > 0)
        dashboardOverviewAddIssue(card, "system.pricing.blocked", "error", "Budgets blocked " + health::counted(stats.blocked_syncs_24h, "sync") + " in the last 24 hours.",
                                  {.evidence = {health::anyOf("pricing.blocked", "Syncs blocked by a budget", stats.blocked_syncs_24h, "blocked_syncs", 86400)},
                                   .subjects = dashboardOverviewBudgetSubjects(stats, "critical")}, "blocked_syncs");
    if (stats.warning_notifications > 0)
        dashboardOverviewAddIssue(card, "system.pricing.warnings", "warning", health::counted(stats.warning_notifications, "budget warning") + (stats.warning_notifications == 1 ? " waits" : " wait") + " to be acknowledged.",
                                  {.evidence = {health::anyOf("pricing.warnings", "Unacknowledged budget warnings", stats.warning_notifications, "warnings")},
                                   .subjects = dashboardOverviewBudgetSubjects(stats, "warning")}, "warnings");

    return card;
}

DashboardCardSummary dashboardOverviewBuildPricingProviders(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    card.severity = dashboardOverviewBudgetSeverity(stats);
    card.summary = "Provider S3 budget pressure is based on active policy trends.";

    std::map<std::string, double> totals;
    std::map<std::string, double> projections;
    for (const auto& trend : stats.trends) {
        if (trend.window_type != "monthly") continue;
        const auto provider = trend.provider_key.value_or("global");
        totals[provider] += dashboardOverviewBudgetNumber(trend.total_cost);
        if (trend.projected_window_cost) projections[provider] += dashboardOverviewBudgetNumber(*trend.projected_window_cost);
    }

    // A provider without a monthly budget window has no measured spend: unknown, not zero.
    const auto amountFor = [](const std::map<std::string, double>& values, const std::string& provider) {
        const auto it = values.find(provider);
        return it == values.end() ? std::nullopt : std::optional<double>(it->second);
    };
    for (const auto& provider : {std::string{"aws-s3"}, std::string{"cloudflare-r2"}}) {
        dashboardOverviewAddMoneyMetric(card, provider + "_current", provider, amountFor(totals, provider), stats.currency, "info");
        dashboardOverviewAddMoneyMetric(card, provider + "_projected", provider + " Proj", amountFor(projections, provider), stats.currency, "info");
    }
    dashboardOverviewAddMetric(card, "provider_policies", "Policies", dashboardOverviewFormatCount(stats.active_policies), stats.active_policies == 0 ? "info" : "healthy", stats.active_policies);
    return card;
}

DashboardCardSummary dashboardOverviewBuildPricingVaults(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    card.severity = dashboardOverviewBudgetSeverity(stats);

    std::map<std::uint32_t, double> totals;
    std::uint32_t overageVaults = 0;
    std::vector<health::Subject> overage;
    const auto names = vh::db::query::vault::Vault::names();
    for (const auto& trend : stats.trends) {
        if (!trend.vault_id || trend.window_type != "monthly") continue;
        totals[*trend.vault_id] += dashboardOverviewBudgetNumber(trend.total_cost);
        if (!trend.projected_overage) continue;
        ++overageVaults;
        overage.push_back(health::vaultSubject(*trend.vault_id, "projected_overage",
                                               *trend.projected_overage + " " + trend.currency + " over its budget of " +
                                                   trend.limit.value_or("unknown") + " this month, at the current rate",
                                               dashboardOverviewNameOf(*trend.vault_id, names)));
    }
    const auto top = std::max_element(totals.begin(), totals.end(), [](const auto& a, const auto& b) {
        return a.second < b.second;
    });

    card.summary = totals.empty() ? "No vault-scoped S3 budget spend is visible." : "Vault spend trends are available.";
    dashboardOverviewAddMetric(card, "tracked_vaults", "Vaults", dashboardOverviewFormatCount(totals.size()), totals.empty() ? "info" : "healthy", static_cast<double>(totals.size()));
    dashboardOverviewAddMetric(card, "top_vault", "Top Vault", top == totals.end() ? "none" : [&] {
        const auto name = dashboardOverviewNameOf(top->first, names);
        return name.empty() ? std::to_string(top->first) : name;
    }(), "info");
    dashboardOverviewAddMoneyMetric(card, "top_spend", "Top Spend", top == totals.end() ? std::nullopt : std::optional<double>(top->second), stats.currency, "info");
    dashboardOverviewAddMetric(card, "projected_overage_vaults", "Overage", dashboardOverviewFormatCount(overageVaults), overageVaults == 0 ? "healthy" : "warning", overageVaults);
    if (overageVaults > 0) {
        card.severity = "warning";
        dashboardOverviewAddIssue(card, "system.pricing.vault_overage", "warning", health::counted(overageVaults, "vault budget") + " will be exceeded this month at the current rate.",
                                  {.evidence = {health::anyOf("pricing.projected_overage", "Vault budgets heading over", overageVaults, "projected_overage_vaults")},
                                   .subjects = std::move(overage)}, "projected_overage_vaults");
    }
    return card;
}

DashboardCardSummary dashboardOverviewBuildPricingAlerts(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    card.severity = stats.critical_notifications > 0 ? "error" : stats.warning_notifications > 0 ? "info" : "healthy";
    card.summary = stats.unacknowledged_notifications == 0 ? "No active budget alerts require acknowledgement." : "Budget alerts require review.";

    dashboardOverviewAddMetric(card, "unacknowledged", "Unacked", dashboardOverviewFormatCount(stats.unacknowledged_notifications), stats.unacknowledged_notifications == 0 ? "healthy" : "warning", stats.unacknowledged_notifications);
    dashboardOverviewAddMetric(card, "critical", "Critical", dashboardOverviewFormatCount(stats.critical_notifications), stats.critical_notifications == 0 ? "healthy" : "error", stats.critical_notifications);
    dashboardOverviewAddMetric(card, "warnings", "Warnings", dashboardOverviewFormatCount(stats.warning_notifications), stats.warning_notifications == 0 ? "healthy" : "warning", stats.warning_notifications);
    dashboardOverviewAddMetric(card, "active_alerts", "Active", dashboardOverviewFormatCount(stats.active_notifications.size()), stats.active_notifications.empty() ? "healthy" : "warning", static_cast<double>(stats.active_notifications.size()));
    if (stats.critical_notifications > 0)
        dashboardOverviewAddIssue(card, "system.pricing.critical_alerts", "error", health::counted(stats.critical_notifications, "critical budget alert") + (stats.critical_notifications == 1 ? " waits" : " wait") + " to be acknowledged.",
                                  {.evidence = {health::anyOf("pricing.critical_alerts", "Unacknowledged critical budget alerts", stats.critical_notifications, "critical")},
                                   .subjects = dashboardOverviewBudgetSubjects(stats, "critical")}, "critical");
    return card;
}

DashboardCardSummary dashboardOverviewBuildPricingCatalog(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    std::uint32_t stale = 0;
    std::uint32_t unverified = 0;
    std::uint32_t unsupported = 0;
    std::vector<health::Subject> problems;
    for (const auto& notification : stats.active_notifications) {
        const auto before = stale + unverified + unsupported;
        if (notification.type == "pricing.catalog_stale") ++stale;
        if (notification.type == "pricing.catalog_unverified") ++unverified;
        if (notification.type == "pricing.provider_unsupported") ++unsupported;
        if (stale + unverified + unsupported > before)
            problems.push_back({.kind = "provider", .id = notification.provider_key.value_or(""), .reason = notification.type,
                                .detail = dashboardOverviewText(notification.message)});
    }
    const auto issues = stale + unverified + unsupported;
    card.severity = issues == 0 ? "healthy" : "warning";
    card.summary = issues == 0 ? "No active pricing catalog health alerts." : "Pricing catalog health alerts are active.";
    dashboardOverviewAddMetric(card, "catalog_issues", "Issues", dashboardOverviewFormatCount(issues), issues == 0 ? "healthy" : "warning", issues);
    dashboardOverviewAddMetric(card, "stale", "Stale", dashboardOverviewFormatCount(stale), stale == 0 ? "healthy" : "warning", stale);
    dashboardOverviewAddMetric(card, "unverified", "Unverified", dashboardOverviewFormatCount(unverified), unverified == 0 ? "healthy" : "warning", unverified);
    dashboardOverviewAddMetric(card, "unsupported", "Unsupported", dashboardOverviewFormatCount(unsupported), unsupported == 0 ? "healthy" : "warning", unsupported);
    if (issues > 0)
        dashboardOverviewAddIssue(card, "system.pricing.catalog", "warning", health::counted(issues, "problem") + " with the price catalog " + (issues == 1 ? "affects" : "affect") + " budgets: " + std::to_string(stale) + " stale, " +
                                      std::to_string(unverified) + " unverified, " + std::to_string(unsupported) + " unsupported.",
                                  {.evidence = {health::anyOf("pricing.catalog", "Price catalog problems", issues, "catalog_issues")},
                                   .subjects = std::move(problems)}, "catalog_issues");
    addPricingSourceFinding(card, vh::storage::s3::pricing::pricingSourceDecisionNeeded(
                                      vh::config::Registry::get().pricing, vh::storage::s3::pricing::nodeHasPricedUpstream()));
    addManagedPriceBotFindings(card, vh::storage::s3::pricing::managedPriceBotStatus());
    return card;
}

DashboardCardSummary dashboardOverviewBuildPricingOverrides(const DashboardOverviewCardDescriptor& descriptor) {
    auto card = dashboardOverviewBaseCard(descriptor);
    const auto stats = vh::storage::s3::pricing::PriceBudgetService{}.dashboardStats();
    std::uint32_t approved = 0;
    std::uint32_t denied = 0;
    std::uint32_t used = 0;
    for (const auto& budgetOverride : stats.recent_overrides) {
        if (budgetOverride.status == "approved") ++approved;
        if (budgetOverride.status == "denied") ++denied;
        if (budgetOverride.status == "used") ++used;
    }
    card.severity = stats.pending_overrides > 0 ? "warning" : stats.blocked_syncs_24h > 0 ? "info" : "healthy";
    card.summary = stats.pending_overrides > 0 ? "Budget override requests are waiting for review." : "No pending budget override requests.";
    dashboardOverviewAddMetric(card, "blocked_syncs", "Blocked 24h", dashboardOverviewFormatCount(stats.blocked_syncs_24h), stats.blocked_syncs_24h == 0 ? "healthy" : "error", stats.blocked_syncs_24h);
    dashboardOverviewAddMetric(card, "pending", "Pending", dashboardOverviewFormatCount(stats.pending_overrides), stats.pending_overrides == 0 ? "healthy" : "warning", stats.pending_overrides);
    dashboardOverviewAddMetric(card, "approved", "Approved", dashboardOverviewFormatCount(approved), "info", approved);
    dashboardOverviewAddMetric(card, "denied", "Denied", dashboardOverviewFormatCount(denied), denied == 0 ? "healthy" : "info", denied);
    dashboardOverviewAddMetric(card, "used", "Used", dashboardOverviewFormatCount(used), "info", used);
    if (stats.pending_overrides > 0)
        dashboardOverviewAddIssue(card, "system.pricing.pending_overrides", "warning", health::counted(stats.pending_overrides, "request") + " to go over a budget " + (stats.pending_overrides == 1 ? "waits" : "wait") + " for a decision.",
                                  {.evidence = {health::anyOf("pricing.pending_overrides", "Override requests waiting", stats.pending_overrides, "pending")}}, "pending");
    return card;
}

DashboardCardSummary dashboardOverviewBuildKnownCard(const DashboardOverviewCardDescriptor& descriptor) {
    try {
        if (descriptor.id == "system.health") return dashboardOverviewBuildSystemHealth(descriptor);
        if (descriptor.id == "system.threadpools") return dashboardOverviewBuildThreadPools(descriptor);
        if (descriptor.id == "system.connections") return dashboardOverviewBuildConnections(descriptor);
        if (descriptor.id == "system.fuse") return dashboardOverviewBuildFuse(descriptor);
        if (descriptor.id == "system.fs_cache") return dashboardOverviewBuildFsCache(descriptor);
        if (descriptor.id == "system.http_cache") return dashboardOverviewBuildHttpCache(descriptor);
        if (descriptor.id == "system.storage") return dashboardOverviewBuildStorage(descriptor);
        if (descriptor.id == "system.db") return dashboardOverviewBuildDb(descriptor);
        if (descriptor.id == "system.retention") return dashboardOverviewBuildRetention(descriptor);
        if (descriptor.id == "system.operations") return dashboardOverviewBuildOperations(descriptor);
        if (descriptor.id == "system.pricing_budget") return dashboardOverviewBuildPricingBudget(descriptor);
        if (descriptor.id == "system.pricing_providers") return dashboardOverviewBuildPricingProviders(descriptor);
        if (descriptor.id == "system.pricing_vaults") return dashboardOverviewBuildPricingVaults(descriptor);
        if (descriptor.id == "system.pricing_alerts") return dashboardOverviewBuildPricingAlerts(descriptor);
        if (descriptor.id == "system.pricing_catalog") return dashboardOverviewBuildPricingCatalog(descriptor);
        if (descriptor.id == "system.pricing_overrides") return dashboardOverviewBuildPricingOverrides(descriptor);
        if (descriptor.id == "system.trends") return dashboardOverviewBuildTrends(descriptor);
        return dashboardOverviewUnavailableCard(descriptor, "This card is not built by this server.");
    } catch (const std::exception& e) {
        return dashboardOverviewUnavailableCard(descriptor, e.what());
    }
}

DashboardCardSummary dashboardOverviewBuildCard(const DashboardOverviewCardDescriptor& descriptor) {
    // Asking for a card there is none of is the caller's mistake, not the server's health.
    const auto known = dashboardOverviewCardDescriptors();
    if (std::ranges::find(known, descriptor.id, &DashboardOverviewCardDescriptor::id) == known.end())
        return dashboardOverviewUnavailableCard(descriptor, "Unknown dashboard card.");
    auto card = dashboardOverviewBuildKnownCard(descriptor);
    addUnexplainedFinding(card);
    return card;
}

DashboardOverviewCardDescriptor dashboardOverviewDescriptorForUnknown(const std::string& id) {
    return {
        .id = id,
        .sectionId = "runtime",
        .title = id.empty() ? "Unknown Card" : id,
        .description = "Requested dashboard card is not registered.",
        .href = "/health",
        .variant = "tiles",
        .size = "2x1",
    };
}

std::vector<DashboardOverviewCardDescriptor> dashboardOverviewRequestedDescriptors(const DashboardOverviewRequest& request) {
    const auto descriptors = dashboardOverviewCardDescriptors();
    if (request.cards.empty()) return descriptors;

    std::unordered_map<std::string, DashboardOverviewCardDescriptor> byId;
    for (const auto& descriptor : descriptors) byId.emplace(descriptor.id, descriptor);

    std::vector<DashboardOverviewCardDescriptor> out;
    out.reserve(request.cards.size());
    for (const auto& requested : request.cards) {
        auto descriptor = byId.contains(requested.id) ? byId.at(requested.id) : dashboardOverviewDescriptorForUnknown(requested.id);
        if (!requested.variant.empty()) descriptor.variant = requested.variant;
        if (!requested.size.empty()) descriptor.size = requested.size;
        out.push_back(std::move(descriptor));
    }
    return out;
}

DashboardSectionSummary dashboardOverviewBuildSection(
    const DashboardOverviewSectionDescriptor& descriptor,
    const std::vector<DashboardCardSummary>& cards
) {
    DashboardSectionSummary section;
    section.id = descriptor.id;
    section.title = descriptor.title;
    section.description = descriptor.description;
    section.href = descriptor.href;
    section.severity = "healthy";
    section.checkedAt = dashboardOverviewUnixTimestamp();

    bool hasCard = false;
    bool hasUnknown = false;
    for (const auto& card : cards) {
        if (card.sectionId != descriptor.id) continue;
        hasCard = true;
        if (card.severity == "unknown") hasUnknown = true;
        if (card.available) section.severity = dashboardOverviewWorstSeverity(section.severity, card.severity);
        else if (!card.warnings.empty()) section.severity = dashboardOverviewWorstSeverity(section.severity, "warning");
        section.warningCount += static_cast<std::uint32_t>(card.warnings.size());
        section.errorCount += static_cast<std::uint32_t>(card.errors.size());
        section.checkedAt = std::max(section.checkedAt, card.checkedAt);

        for (const auto& metric : card.metrics) {
            if (section.metrics.size() >= 4) break;
            auto sectionMetric = metric;
            sectionMetric.href = card.href;
            section.metrics.push_back(std::move(sectionMetric));
        }
        for (const auto& warning : card.warnings) section.warnings.push_back(warning);
        for (const auto& error : card.errors) section.errors.push_back(error);
    }

    if (!hasCard) {
        section.severity = "unavailable";
        section.summary = "No dashboard cards are registered for this section.";
    } else if (section.errorCount > 0) {
        section.summary = section.title + " has errors that need attention.";
    } else if (section.warningCount > 0) {
        section.summary = section.title + " has warnings to review.";
    } else if (hasUnknown) {
        section.severity = dashboardOverviewWorstSeverity(section.severity, "unknown");
        section.summary = section.title + " has unknown telemetry.";
    } else {
        section.summary = section.title + " looks healthy.";
    }

    return section;
}

void dashboardOverviewAddAttention(DashboardOverview& overview, const DashboardCardSummary& card, const DashboardIssueSummary& issue) {
    overview.attention.push_back({
        .code = issue.code,
        .severity = issue.severity,
        .cardId = card.id,
        .title = card.title,
        .message = issue.message,
        .href = issue.href ? issue.href : std::optional<std::string>(card.href),
        .metricKey = issue.metricKey,
        .why = issue.why,
    });
}

}

namespace dashboard_tone {

std::string zeroIsHealthy(const std::optional<std::uint64_t>& value, const std::string& nonZeroTone) {
    if (!value) return "unknown";
    return *value == 0 ? "healthy" : nonZeroTone;
}

std::string fuseErrnoTypes(const std::size_t errnoTypes, const std::uint64_t alertableErrnoTypes, const std::string& cardSeverity) {
    if (errnoTypes == 0) return "healthy";
    if (alertableErrnoTypes == 0) return "info";
    return cardSeverity;
}

}

DashboardOverview DashboardOverview::snapshot(const DashboardOverviewRequest& request) {
    return build(request, true);
}

DashboardOverview DashboardOverview::severity() {
    return build({}, false);
}

DashboardOverview DashboardOverview::build(const DashboardOverviewRequest& request, const bool full) {
    DashboardOverview overview;
    overview.checkedAt = dashboardOverviewUnixTimestamp();
    overview.complete = request.cards.empty();

    const auto descriptors = dashboardOverviewRequestedDescriptors(request);
    overview.cards.reserve(descriptors.size());
    for (const auto& descriptor : descriptors) {
        auto card = dashboardOverviewBuildCard(descriptor);
        card.variant = descriptor.variant;
        card.size = descriptor.size;
        overview.checkedAt = std::max(overview.checkedAt, card.checkedAt);
        overview.cards.push_back(std::move(card));
    }

    const auto wantsSeries = std::any_of(overview.cards.begin(), overview.cards.end(), [](const auto& card) {
        return card.variant == "visual" || card.variant == "graph" || card.id == "system.trends";
    });
    // Trend series and sections are presentation only; severity never reads them, so the severity-only build skips
    // both (and the trend query).
    if (full && wantsSeries) {
        try {
            dashboardOverviewAttachTrendSeries(overview.cards, vh::db::query::stats::Snapshot::systemTrends(24));
        } catch (...) {
            // Trend series are an optional dashboard-home enhancement. Card summaries remain valid without them.
        }
    }

    if (full) {
        for (const auto& descriptor : dashboardOverviewSectionDescriptors()) {
            overview.sections.push_back(dashboardOverviewBuildSection(descriptor, overview.cards));
        }
    }

    std::string worst = "healthy";
    bool sawVisibleStatus = false;
    bool sawUnknown = false;
    for (const auto& card : overview.cards) {
        if (card.available) {
            sawVisibleStatus = true;
            if (card.severity == "unknown") sawUnknown = true;
            worst = dashboardOverviewWorstSeverity(worst, card.severity);
        }
        overview.warningCount += static_cast<std::uint32_t>(card.warnings.size());
        overview.errorCount += static_cast<std::uint32_t>(card.errors.size());
        for (const auto& error : card.errors) dashboardOverviewAddAttention(overview, card, error);
        for (const auto& warning : card.warnings) dashboardOverviewAddAttention(overview, card, warning);
    }

    overview.unattendedErrorCount = overview.errorCount;
    overview.unattendedWarningCount = overview.warningCount;

    if (overview.errorCount > 0) overview.overallStatus = "error";
    else if (overview.warningCount > 0) overview.overallStatus = "warning";
    else if (!sawVisibleStatus) overview.overallStatus = "unavailable";
    else if (sawUnknown || worst == "unknown") overview.overallStatus = "unknown";
    else overview.overallStatus = worst;

    std::sort(overview.attention.begin(), overview.attention.end(), [](const auto& a, const auto& b) {
        if (dashboardOverviewSeverityRank(a.severity) != dashboardOverviewSeverityRank(b.severity))
            return dashboardOverviewSeverityRank(a.severity) > dashboardOverviewSeverityRank(b.severity);
        return a.title < b.title;
    });

    return overview;
}

DashboardOverviewRequest dashboardOverviewRequestFromJson(const nlohmann::json& payload) {
    DashboardOverviewRequest request;
    if (!payload.is_object()) return request;

    request.scope = payload.value("scope", request.scope);
    request.mode = payload.value("mode", request.mode);

    const auto cardsIt = payload.find("cards");
    if (cardsIt != payload.end() && cardsIt->is_array()) {
        for (const auto& raw : *cardsIt) {
            if (!raw.is_object()) continue;
            DashboardCardRequest card{
                .id = raw.value("id", std::string{}),
                .variant = raw.value("variant", std::string{}),
                .size = raw.value("size", std::string{}),
            };
            if (!card.id.empty()) request.cards.push_back(std::move(card));
        }
    }

    return request;
}

void to_json(nlohmann::json& j, const DashboardMetricSummary& metric) {
    j = nlohmann::json{
        {"key", metric.key},
        {"label", metric.label},
        {"value", metric.value},
        {"unit", dashboardOverviewNullable(metric.unit)},
        {"tone", metric.tone},
        {"numeric_value", dashboardOverviewNullable(metric.numericValue)},
        {"href", dashboardOverviewNullable(metric.href)},
    };
}

void to_json(nlohmann::json& j, const DashboardGraphPoint& point) {
    j = nlohmann::json{
        {"created_at", point.createdAt},
        {"value", point.value},
    };
}

void to_json(nlohmann::json& j, const DashboardGraphSeries& series) {
    j = nlohmann::json{
        {"key", series.key},
        {"label", series.label},
        {"unit", series.unit},
        {"tone", series.tone},
        {"points", series.points},
    };
}

void to_json(nlohmann::json& j, const DashboardIssueSummary& issue) {
    j = nlohmann::json{
        {"code", issue.code},
        {"severity", issue.severity},
        {"message", issue.message},
        {"href", dashboardOverviewNullable(issue.href)},
        {"metric_key", dashboardOverviewNullable(issue.metricKey)},
    };
}

void to_json(nlohmann::json& j, const DashboardAttentionItem& item) {
    j = nlohmann::json{
        {"code", item.code},
        {"severity", item.severity},
        {"card_id", item.cardId},
        {"title", item.title},
        {"message", item.message},
        {"href", dashboardOverviewNullable(item.href)},
        {"metric_key", dashboardOverviewNullable(item.metricKey)},
        {"state", item.state},
    };
}

void to_json(nlohmann::json& j, const DashboardCardSummary& card) {
    j = nlohmann::json{
        {"id", card.id},
        {"section_id", card.sectionId},
        {"title", card.title},
        {"description", card.description},
        {"href", card.href},
        {"variant", card.variant},
        {"size", card.size},
        {"severity", card.severity},
        {"available", card.available},
        {"unavailable_reason", dashboardOverviewNullable(card.unavailableReason)},
        {"summary", card.summary},
        {"metrics", card.metrics},
        {"series", card.series},
        {"warnings", card.warnings},
        {"errors", card.errors},
        {"checked_at", card.checkedAt},
    };
}

void to_json(nlohmann::json& j, const DashboardSectionSummary& section) {
    j = nlohmann::json{
        {"id", section.id},
        {"title", section.title},
        {"description", section.description},
        {"href", section.href},
        {"severity", section.severity},
        {"warning_count", section.warningCount},
        {"error_count", section.errorCount},
        {"summary", section.summary},
        {"metrics", section.metrics},
        {"warnings", section.warnings},
        {"errors", section.errors},
        {"checked_at", section.checkedAt},
    };
}

nlohmann::json dashboardSeverityJson(const DashboardOverview& overview) {
    return nlohmann::json{
        {"overall_status", overview.overallStatus},
        {"error_count", overview.errorCount},
        {"warning_count", overview.warningCount},
        {"unattended_error_count", overview.unattendedErrorCount},
        {"unattended_warning_count", overview.unattendedWarningCount},
        {"checked_at", overview.checkedAt},
    };
}

void to_json(nlohmann::json& j, const DashboardOverview& overview) {
    j = nlohmann::json{
        {"overall_status", overview.overallStatus},
        {"warning_count", overview.warningCount},
        {"error_count", overview.errorCount},
        {"unattended_warning_count", overview.unattendedWarningCount},
        {"unattended_error_count", overview.unattendedErrorCount},
        {"checked_at", overview.checkedAt},
        {"attention", overview.attention},
        {"sections", overview.sections},
        {"cards", overview.cards},
    };
}

}

namespace vh::stats::model {

void addUnexplainedFinding(DashboardCardSummary& card) {
    if (card.severity == "healthy" || card.severity == "info" || !card.warnings.empty() || !card.errors.empty()) return;
    dashboardOverviewAddIssue(card, card.id + kCardUnavailableSuffix, "warning",
                              card.available ? card.title + " reports \"" + card.severity + "\" and not why."
                                             : card.title + " could not be checked: " + card.unavailableReason.value_or(card.summary),
                              {.evidence = {health::unmeasured(card.id + ".checked", card.title + " could be checked")},
                               .subjects = {{.kind = "card", .id = card.id, .detail = card.available ? std::nullopt : card.unavailableReason}}});
}

void fillDatabaseCard(DashboardCardSummary& card, const DbStats& stats) {
    card.checkedAt = stats.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats.status);
    card.summary = stats.connected ? "Database telemetry is live." : "Database is not connected.";

    const auto concerns = dbConcerns(stats);
    const auto tone = [&concerns](const std::string& key, const bool measured) -> std::string {
        if (!measured) return "unknown";
        const auto it = std::ranges::find(concerns, key, &DbConcern::metricKey);
        return it == concerns.end() ? "healthy" : it->severity;
    };

    dashboardOverviewAddMetric(card, "size", "DB Size", units::sizeText(stats.dbSizeBytes), "info", static_cast<double>(stats.dbSizeBytes), "bytes");
    dashboardOverviewAddMetric(card, "connections", "Connections", dashboardOverviewFormatCount(stats.connectionsTotal), tone("connections", stats.connected), static_cast<double>(stats.connectionsTotal));
    dashboardOverviewAddMetric(card, "active_connections", "Active", dashboardOverviewFormatCount(stats.connectionsActive), "info", static_cast<double>(stats.connectionsActive));
    dashboardOverviewAddMetric(card, "idle_connections", "Idle", dashboardOverviewFormatCount(stats.connectionsIdle), "info", static_cast<double>(stats.connectionsIdle));
    dashboardOverviewAddMetric(card, "idle_tx_connections", "Idle Tx", dashboardOverviewFormatCount(stats.connectionsIdleInTransaction), stats.connectionsIdleInTransaction == 0 ? "healthy" : "info", static_cast<double>(stats.connectionsIdleInTransaction));
    dashboardOverviewAddMetric(card, "max_connections", "Max Conn", stats.connectionsMax ? dashboardOverviewFormatCount(*stats.connectionsMax) : "unknown", "info", dashboardOverviewOptionalDouble(stats.connectionsMax));
    dashboardOverviewAddMetric(card, "cache_hit", "Cache Hit 1h", stats.cacheHitRatio ? dashboardOverviewFormatPercent(*stats.cacheHitRatio) : stats.connected ? "not enough reads yet" : "unknown", stats.connected ? "info" : "unknown", stats.cacheHitRatio);
    dashboardOverviewAddMetric(card, "slow_queries", "Slow Queries", stats.slowQueryCount ? dashboardOverviewFormatCount(*stats.slowQueryCount) : "unknown", dashboard_tone::zeroIsHealthy(stats.slowQueryCount, "info"), dashboardOverviewOptionalDouble(stats.slowQueryCount));
    dashboardOverviewAddMetric(card, "deadlocks", "Deadlocks 24h", stats.deadlocks24h ? dashboardOverviewFormatCount(*stats.deadlocks24h) : "unknown", tone("deadlocks", stats.deadlocks24h.has_value()), dashboardOverviewOptionalDouble(stats.deadlocks24h));
    dashboardOverviewAddMetric(card, "temp_bytes_24h", "Temp Written 24h", stats.tempBytes24h ? units::sizeText(*stats.tempBytes24h) : "unknown", stats.tempBytes24h ? "info" : "unknown", dashboardOverviewOptionalDouble(stats.tempBytes24h), "bytes");
    dashboardOverviewAddMetric(card, "oldest_tx", "Oldest Tx", !stats.connected ? "unknown" : dashboardOverviewFormatOptionalDuration(stats.oldestTransactionAgeSeconds), tone("oldest_tx", stats.connected), dashboardOverviewOptionalDouble(stats.oldestTransactionAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "largest_tables", "Tables", dashboardOverviewFormatCount(stats.largestTables.size()), "info", static_cast<double>(stats.largestTables.size()));

    if (!stats.connected) {
        dashboardOverviewAddIssue(card, "system.db.disconnected", "error", stats.error.value_or("Database connection is unavailable."),
                                  {.evidence = {health::notSo("db.connected", "Database connected")},
                                   .subjects = {{.kind = "component", .id = "database", .detail = stats.error}}});
        card.unchecked = {"system.db.critical", "system.db.warning"};
        return;
    }
    const auto worded = [&concerns](const std::string& severity) {
        std::tuple<std::string, std::optional<std::string>, health::Why> out;
        auto& [message, metric, why] = out;
        for (const auto& c : concerns) {
            if (c.severity != severity) continue;
            message += (message.empty() ? "" : " ") + c.message;
            if (!metric) metric = c.metricKey;
            why.evidence.push_back(c.evidence);
        }
        return out;
    };
    if (const auto [message, metric, why] = worded("error"); metric)
        dashboardOverviewAddIssue(card, "system.db.critical", "error", message, why, metric);
    if (const auto [message, metric, why] = worded("warning"); metric)
        dashboardOverviewAddIssue(card, "system.db.warning", "warning", message, why, metric);
}

void fillOperationsCard(DashboardCardSummary& card, const OperationStats& stats, const VaultNames& names) {
    card.checkedAt = stats.checkedAt;
    card.severity = dashboardOverviewSeverityFromStatus(stats.overallStatus);
    card.summary = stats.overallStatus == "healthy" ? "No stuck work is visible." : "Operation queue needs attention.";

    const auto uploadProgress =
        stats.uploadBytesExpectedActive > 0 ?
            static_cast<double>(stats.uploadBytesReceivedActive) / static_cast<double>(stats.uploadBytesExpectedActive)
        : 0.0;

    dashboardOverviewAddMetric(card, "pending", "Pending", dashboardOverviewFormatCount(stats.pendingOperations), stats.pendingOperations == 0 ? "healthy" : "info", static_cast<double>(stats.pendingOperations));
    dashboardOverviewAddMetric(card, "in_progress", "In Progress", dashboardOverviewFormatCount(stats.inProgressOperations), "info", static_cast<double>(stats.inProgressOperations));
    dashboardOverviewAddMetric(card, "stalled", "Stalled", dashboardOverviewFormatCount(stats.stalledOperations + stats.stalledShareUploads), stats.stalledOperations + stats.stalledShareUploads == 0 ? "healthy" : "error", static_cast<double>(stats.stalledOperations + stats.stalledShareUploads));
    dashboardOverviewAddMetric(card, "failed_24h", "Failed 24h", dashboardOverviewFormatCount(stats.failedOperations24h + stats.failedShareUploads24h), stats.failedOperations24h + stats.failedShareUploads24h == 0 ? "healthy" : "warning", static_cast<double>(stats.failedOperations24h + stats.failedShareUploads24h));
    dashboardOverviewAddMetric(card, "cancelled_24h", "Cancelled 24h", dashboardOverviewFormatCount(stats.cancelledOperations24h), "info", static_cast<double>(stats.cancelledOperations24h));
    dashboardOverviewAddMetric(card, "active_uploads", "Uploads", dashboardOverviewFormatCount(stats.activeShareUploads), stats.activeShareUploads == 0 ? "healthy" : "info", static_cast<double>(stats.activeShareUploads));
    dashboardOverviewAddMetric(card, "stalled_uploads", "Stalled Uploads", dashboardOverviewFormatCount(stats.stalledShareUploads), stats.stalledShareUploads == 0 ? "healthy" : "error", static_cast<double>(stats.stalledShareUploads));
    dashboardOverviewAddMetric(card, "failed_uploads_24h", "Failed Uploads", dashboardOverviewFormatCount(stats.failedShareUploads24h), stats.failedShareUploads24h == 0 ? "healthy" : "warning", static_cast<double>(stats.failedShareUploads24h));
    dashboardOverviewAddMetric(card, "upload_progress", "Upload Progress", dashboardOverviewFormatPercent(uploadProgress), "info", uploadProgress);
    dashboardOverviewAddMetric(card, "upload_received", "Upload In", units::sizeText(stats.uploadBytesReceivedActive), "info", static_cast<double>(stats.uploadBytesReceivedActive), "bytes");
    dashboardOverviewAddMetric(card, "upload_expected", "Upload Total", units::sizeText(stats.uploadBytesExpectedActive), "info", static_cast<double>(stats.uploadBytesExpectedActive), "bytes");
    dashboardOverviewAddMetric(card, "oldest_pending", "Oldest Pending", dashboardOverviewFormatOptionalDuration(stats.oldestPendingOperationAgeSeconds), stats.oldestPendingOperationAgeSeconds ? "info" : "healthy", dashboardOverviewOptionalDouble(stats.oldestPendingOperationAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "oldest_active", "Oldest Active", dashboardOverviewFormatOptionalDuration(stats.oldestInProgressOperationAgeSeconds), "info", dashboardOverviewOptionalDouble(stats.oldestInProgressOperationAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "oldest_upload", "Oldest Upload", dashboardOverviewFormatOptionalDuration(stats.oldestActiveUploadAgeSeconds), "info", dashboardOverviewOptionalDouble(stats.oldestActiveUploadAgeSeconds), "seconds");
    dashboardOverviewAddMetric(card, "move_ops", "Move", dashboardOverviewFormatCount(dashboardOverviewMapCount(stats.operationsByType, "move")), "info", static_cast<double>(dashboardOverviewMapCount(stats.operationsByType, "move")));
    dashboardOverviewAddMetric(card, "copy_ops", "Copy", dashboardOverviewFormatCount(dashboardOverviewMapCount(stats.operationsByType, "copy")), "info", static_cast<double>(dashboardOverviewMapCount(stats.operationsByType, "copy")));
    dashboardOverviewAddMetric(card, "rename_ops", "Rename", dashboardOverviewFormatCount(dashboardOverviewMapCount(stats.operationsByType, "rename")), "info", static_cast<double>(dashboardOverviewMapCount(stats.operationsByType, "rename")));
    dashboardOverviewAddMetric(card, "success_ops", "Success", dashboardOverviewFormatCount(dashboardOverviewMapCount(stats.operationsByStatus, "success")), "healthy", static_cast<double>(dashboardOverviewMapCount(stats.operationsByStatus, "success")));
    dashboardOverviewAddMetric(card, "error_ops", "Error", dashboardOverviewFormatCount(dashboardOverviewMapCount(stats.operationsByStatus, "error")), dashboardOverviewMapCount(stats.operationsByStatus, "error") == 0 ? "healthy" : "info", static_cast<double>(dashboardOverviewMapCount(stats.operationsByStatus, "error")));

    addOperationFindings(card, stats, names);
}

namespace {

// Why an operation failed, in words that name no file: whoever sees the server's health need not see the vault. What is stored
// quotes paths, so only an error known to hold none is told as it is.
std::optional<std::string> operationFailureText(const RecentOperationError& failure) {
    if (!failure.error || failure.error->empty()) return std::nullopt;
    // The engine's own words stand behind the paths ("Failed to rename /a to /b: the destination already exists"): a name that reads
    // like a reason is none.
    auto text = std::string_view(*failure.error);
    if (const auto at = failure.path.empty() ? std::string_view::npos : text.rfind(failure.path + ": "); at != std::string_view::npos)
        text.remove_prefix(at + failure.path.size() + 2);
    struct Known { const char* part; const char* words; };
    for (const auto& [part, words] : std::to_array<Known>({{"already exists", "the target exists already"}, {"File exists", "the target exists already"},
                                      {"ermission denied", "permission denied"}, {"not permitted", "permission denied"},
                                      {"No space left", "No space left on device"},
                                      {"space left in the vault's quota or", "the disk or the vault's quota is full"},
                                      {"into itself", "a folder can't go into itself"},
                                      {"Input/output error", "the disk or its filesystem reported an error"}, {"quota", "the vault's quota is used up"},
                                      {"does not exist", "the source or the target folder is gone"},
                                      {"No such file", "the source or the target folder is gone"},
                                      {"Directory not empty", "the target folder isn't empty"}, {"ead-only", "the vault is read-only"}}))
        if (text.contains(part)) return words;
    const auto name = failure.path.substr(failure.path.rfind('/') + 1);
    if (text.contains('/') || (!name.empty() && text.contains(name))) return "its error names a file; the operation queue shows it";
    return std::string(text);
}

// "1 operation or upload", "3 operations or uploads"
std::string operationsText(const std::uint64_t n) {
    return n == 1 ? "1 operation or upload" : std::to_string(n) + " operations or uploads";
}

}

void addOperationFindings(DashboardCardSummary& card, const OperationStats& stats, const VaultNames& names) {
    const auto stalled = stats.stalledOperations + stats.stalledShareUploads;
    const auto failed = stats.failedOperations24h + stats.failedShareUploads24h;
    if (stalled > 0) {
        health::Why why{.evidence = {health::anyOf("operations.stalled", "Operations and uploads that don't move", stalled, "stalled")}};
        const auto oldest = [&](const char* kind, const char* metric, const std::uint64_t count, const std::optional<std::uint64_t> age) {
            if (count == 0) return;
            if (stats.stalledNow.empty()) why.subjects.push_back({.kind = "operation", .id = kind, .reason = "stalled",
                                    .detail = std::to_string(count) + (age ? ", the oldest for " + dashboardOverviewFormatDuration(*age) : "")});
            if (age && *age > stats.staleThresholdSeconds)
                why.evidence.push_back({.rule = std::string("operations.stalled.") + kind, .label = "Oldest that doesn't move",
                                        .metricKey = metric, .value = static_cast<double>(*age), .unit = "seconds",
                                        .comparison = "gt", .threshold = static_cast<double>(stats.staleThresholdSeconds)});
        };
        const bool pending = stats.oldestPendingOperationAgeSeconds.value_or(0) > stats.oldestInProgressOperationAgeSeconds.value_or(0);
        oldest("file_operation", pending ? "oldest_pending" : "oldest_active", stats.stalledOperations,
               pending ? stats.oldestPendingOperationAgeSeconds : stats.oldestInProgressOperationAgeSeconds);
        oldest("share_upload", "oldest_upload", stats.stalledShareUploads, stats.oldestActiveUploadAgeSeconds);
        for (const auto& s : stats.stalledNow) {
            const auto vault = dashboardOverviewNameOf(s.vaultId, names, s.vaultName);
            auto detail = vault.empty() ? std::string{} : "in vault \"" + vault + "\"";
            if (s.bytesExpected > 0)
                detail += (detail.empty() ? "" : ", ") + units::sizeText(s.bytesReceived) + " of " + units::sizeText(s.bytesExpected) + " arrived";
            why.subjects.push_back({.kind = "operation", .id = s.source, .name = s.operation, .reason = "stalled",
                                    .detail = dashboardOverviewText(detail), .at = s.startedAt, .recordId = s.id});
        }
        dashboardOverviewAddIssue(card, "system.operations.stalled", "error",
                                  operationsText(stalled) + (stalled == 1 ? " has" : " have") + " not moved for more than " +
                                      dashboardOverviewFormatDuration(stats.staleThresholdSeconds) + ".", std::move(why), "stalled");
    }
    if (failed > 0) {
        health::Why why{.evidence = {health::anyOf("operations.failed", "Failed operations and uploads", failed, "failed_24h", 86400)}};
        for (const auto& e : stats.recentFailures) {
            // The path stays out: whoever sees the health need not see the vault.
            why.subjects.push_back({.kind = "operation", .id = e.source, .name = e.operation, .reason = "failed", .detail = operationFailureText(e),
                                    .at = e.occurredAt, .recordId = e.id.empty() ? std::nullopt : std::optional(e.id), .failure = e.failure});
            if (auto& told = why.subjects.back(); told.failure) told.failure->detail = told.detail.value_or("");
        }
        dashboardOverviewAddIssue(card, "system.operations.failed_recent", "warning",
                                  operationsText(failed) + " failed in the last 24 hours.", std::move(why),
                                  "failed_24h");
    }
}

void addThreadPoolFinding(DashboardCardSummary& card, const ThreadPoolManagerSnapshot& stats) {
    if (stats.overallStatus == "healthy") return;
    const auto& wanted = stats.overallStatus;  // "degraded", "saturated" or "pressured", which are also a pool's
    health::Why why;
    std::vector<std::string> names;
    double worst = 0.0;
    for (const auto& pool : stats.pools) {
        if (pool.status != wanted) continue;
        worst = std::max(worst, pool.pressureRatio);
        names.push_back(pool.name + (wanted == "degraded" ? " (no workers)" : " (" + std::to_string(pool.queueDepth) + " waiting, " +
                                                                                   std::to_string(pool.workerCount) + " workers)"));
        why.subjects.push_back({.kind = "pool", .id = pool.name, .reason = wanted,
                                .detail = std::to_string(pool.queueDepth) + " jobs waiting for " + std::to_string(pool.workerCount) + " workers"});
    }
    if (wanted == "degraded") {
        why.evidence = {health::anyOf("threadpools.without_workers", "Worker pools without workers", names.size())};
        dashboardOverviewAddIssue(card, "system.threadpools.degraded", "error",
                                  "Worker pools have no workers: " + dashboardOverviewList(names) + ".", std::move(why), "workers");
        return;
    }
    const bool saturated = wanted == "saturated";
    // Without a degraded pool the worst of these is the worst of all: the card's "pressure".
    why.evidence = {{.rule = "threadpools.queue_per_worker", .label = "Jobs waiting per worker", .metricKey = "pressure", .value = worst,
                     .comparison = "gt", .threshold = static_cast<double>(saturated ? kPoolSaturatedAbove : kPoolPressuredAbove)}};
    if (saturated)
        dashboardOverviewAddIssue(card, "system.threadpools.saturated", "error",
                                  "Worker pools are saturated: " + dashboardOverviewList(names) + ".", std::move(why), "pressure");
    else
        dashboardOverviewAddIssue(card, "system.threadpools.pressured", "warning",
                                  "Worker pools are under pressure: " + dashboardOverviewList(names) + ".", std::move(why), "pressure");
}

void addFuseErrorFinding(DashboardCardSummary& card, const FuseStatsSnapshot& stats) {
    const auto severity = fuseErrorSeverity(stats);
    if (severity == "healthy") return;
    const bool high = severity == "error";
    health::Why why{.evidence = {{.rule = "fuse.error_rate", .label = "Failed filesystem operations", .metricKey = "alertable_error_rate",
                                  .value = stats.alertableErrorRate60m, .unit = "ratio", .comparison = "gt",
                                  .threshold = high ? kFuseErrorRateError : kFuseErrorRateWarning, .windowSeconds = 3600}}};
    std::vector<std::string> names;
    for (const auto& e : stats.alertableErrnos60m) {
        names.push_back(std::to_string(e.count) + " " + e.name);
        why.subjects.push_back({.kind = "errno", .id = e.name,
                                .name = e.errnoValue > 0 ? std::optional(std::generic_category().message(e.errnoValue)) : std::nullopt,
                                .detail = std::to_string(e.count) + " in the last hour"});
    }
    const auto message = dashboardOverviewFormatPercent(stats.alertableErrorRate60m.value_or(0.0)) +
                         " of filesystem operations failed in the last hour (" + std::to_string(stats.alertableErrors60m) + " of " +
                         std::to_string(stats.ops60m) + (names.empty() ? std::string{} : ": " + dashboardOverviewList(names)) + ").";
    if (high) dashboardOverviewAddIssue(card, "system.fuse.error_rate_high", "error", message, std::move(why), "alertable_error_rate");
    else dashboardOverviewAddIssue(card, "system.fuse.error_rate_elevated", "warning", message, std::move(why), "alertable_error_rate");
}

void addVaultBackendFindings(DashboardCardSummary& card, const StorageBackendStats& stats, const VaultNames& names) {
    const auto collect = [&](const std::string& status, std::string& list) {
        health::Why why;
        for (const auto& v : stats.vaults) {
            if (v.backendStatus != status) continue;
            const auto name = dashboardOverviewNameOf(v.vaultId, names, v.vaultName);
            const std::string words = v.statusReason == "inactive"       ? "it is turned off"
                                      : v.statusReason == "low_space"    ? "it is almost out of space"
                                      : v.statusReason == "no_bucket"    ? "it has no bucket"
                                      : v.statusReason == "not_started"  ? "its storage did not start"
                                      : v.statusReason == "stats_failed" ? "its storage could not be read"
                                                                         : "the reason is unknown";
            list += (list.empty() ? "" : "; ") + (v.vaultId > 0 ? "vault " + dashboardOverviewVaultName(v.vaultId, name)
                                                            : std::string("a vault")) + ": " + words;
            auto subject = health::vaultSubject(v.vaultId, dashboardOverviewText(v.statusReason),
                                                v.lastProviderError ? v.lastProviderError : std::optional(words), name);
            if (v.vaultId == 0) subject.id.clear();
            why.subjects.push_back(std::move(subject));
            if (v.statusEvidence) why.evidence.push_back(*v.statusEvidence);
        }
        if (why.evidence.empty()) why.evidence = {health::anyOf("storage." + status, "Vaults with a problem", why.subjects.size())};
        return why;
    };
    std::string list;
    if (stats.errorVaultCount > 0) {
        auto why = collect("error", list);
        dashboardOverviewAddIssue(card, "system.storage.error_vaults", "error",
                                  health::counted(stats.errorVaultCount, "vault") + " can't use their storage: " + list + ".", std::move(why), "vaults");
    }
    list.clear();
    if (stats.degradedVaultCount > 0) {
        auto why = collect("degraded", list);
        dashboardOverviewAddIssue(card, "system.storage.degraded_vaults", "warning",
                                  health::counted(stats.degradedVaultCount, "vault") + (stats.degradedVaultCount == 1 ? " has" : " have") + " a storage problem: " + list + ".", std::move(why), "vaults");
    }
}

void addRetentionFinding(DashboardCardSummary& card, const RetentionStats& stats) {
    health::Why why;
    if (const auto missing = retentionSettingsMissing(stats); !missing.empty()) {
        for (const auto& name : missing) {
            why.evidence.push_back({.rule = "retention.setting", .label = name, .value = 0.0, .comparison = "eq", .threshold = 0.0});
            why.subjects.push_back({.kind = "setting", .id = name, .reason = "zero"});
        }
        dashboardOverviewAddIssue(card, "system.retention.unknown", "warning",
                                  "Cleanup can't be judged, as these settings are zero: " + dashboardOverviewList(missing) + ".", std::move(why));
        return;
    }
    const auto concerns = retentionConcerns(stats);
    if (concerns.empty()) return;
    std::string list;
    for (const auto& concern : concerns) {
        list += (list.empty() ? "" : "; ") + concern.evidence.label + ": " +
                health::valueText(concern.evidence.value, concern.evidence.unit);
        why.evidence.push_back(concern.evidence);
        why.subjects.push_back(concern.backlog);
    }
    if (concerns.front().severity == "error")
        dashboardOverviewAddIssue(card, "system.retention.overdue", "error", "Cleanup is overdue. " + list + ".", std::move(why));
    else
        dashboardOverviewAddIssue(card, "system.retention.warning", "warning", "Records are past their cleanup time. " + list + ".",
                                  std::move(why));
}

void addPricingSourceFinding(DashboardCardSummary& card, const bool decisionNeeded) {
    if (!decisionNeeded) return;
    dashboardOverviewAddIssue(card, "system.pricing.source_undecided", "warning",
                              "A pricing source has not been chosen: this server has S3 storage and makes no price "
                              "estimates until you choose Full Sovereignty or Sovereignty with Cloud Fallback.",
                              {.evidence = {health::notSo("pricing.source_chosen", "Pricing source chosen")},
                               .subjects = {{.kind = "setting", .id = "pricing.source_policy"}}});
    if (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown") card.severity = "warning";
}

void addOpaqueVaultFigures(DashboardCardSummary& card, const StorageBackendStats& stats) {
    const auto hosted = stats.opaqueVaultCount.value_or(0);
    if (hosted > 0) {
        dashboardOverviewAddMetric(card, "opaque", "Opaque", dashboardOverviewFormatCount(hosted), "info",
                                   static_cast<double>(hosted));
        if (stats.opaqueStorageBytes)
            dashboardOverviewAddMetric(card, "opaque_bytes", "Opaque stored",
                                       units::sizeText(*stats.opaqueStorageBytes), "info",
                                       static_cast<double>(*stats.opaqueStorageBytes), "bytes");
    }
    // Without a backend there is no backend status, and none is missed while opaque vaults are what it hosts.
    if (stats.vaultCountTotal == 0 && hosted > 0 && card.severity == "unknown") {
        card.severity = "healthy";
        card.summary = "This server hosts opaque vaults only.";
    }
    if (stats.vaultCountTotal == 0 && hosted == 0)
        dashboardOverviewAddIssue(card, "system.storage.no_vaults", "warning", "No vault backends are available.",
                                  {.evidence = {{.rule = "storage.vaults", .label = "Vaults with storage", .metricKey = "vaults",
                                                 .value = 0.0, .comparison = "lt", .threshold = 1.0}}}, "vaults");
}

void addSyncFailingFinding(DashboardCardSummary& card, const std::vector<vh::db::query::sync::Event::Failing>& vaults,
                           const VaultNames& names) {
    if (vaults.empty()) return;
    using Runs = vh::db::query::sync::Event;
    std::vector<std::string> list;
    const auto most = std::ranges::max(vaults, {}, &Runs::Failing::runs).runs;
    health::Why why{.evidence = {{.rule = "sync.failing_runs", .label = "Syncs that failed in a row",
                                  .value = static_cast<double>(most), .comparison = "gte",
                                  .threshold = static_cast<double>(Runs::kFailingRuns)}}};
    for (const auto& v : vaults) {
        const auto name = dashboardOverviewNameOf(v.vault_id, names, v.vault_name);
        list.push_back(dashboardOverviewVaultName(v.vault_id, name));
        why.subjects.push_back(health::vaultSubject(v.vault_id, "sync_failed", v.error, name));
        why.subjects.back().failure = v.failure;
        if (v.last_at) why.subjects.back().at = static_cast<std::uint64_t>(*v.last_at);
    }
    const auto ids = dashboardOverviewList(list);
    dashboardOverviewAddIssue(card, "system.storage.sync_failing", "error",
                              (vaults.size() == 1 ? "Vault " + ids + " has" : "Vaults " + ids + " have") +
                                  " failed every recent sync. Changes may not be reaching the upstream storage.",
                              std::move(why), "vaults");
    card.severity = "error";
}

void addSyncStallingFinding(DashboardCardSummary& card, const std::vector<vh::db::query::sync::Event::Stalling>& buckets,
                            const VaultNames& names) {
    using Runs = vh::db::query::sync::Event;
    std::vector<std::string> list;
    health::Why why;
    unsigned int most = 0;
    for (const auto& b : buckets) {
        most = std::max(most, b.runs);
        const auto name = dashboardOverviewNameOf(b.vault_id, names, b.vault_name);
        if (const auto told = dashboardOverviewVaultName(b.vault_id, name); list.empty() || list.back() != told) list.push_back(told);
        why.subjects.push_back(health::vaultSubject(
            b.vault_id, "sync_stalled", dashboardOverviewText(stallReason(b)), name));
        why.subjects.back().failure = b.failure;
        if (b.last_at) why.subjects.back().at = static_cast<std::uint64_t>(*b.last_at);
    }
    if (list.empty()) return;
    why.evidence = {{.rule = "sync.stalling_runs", .label = "Syncs that stalled in a row", .value = static_cast<double>(most),
                     .comparison = "gte", .threshold = static_cast<double>(Runs::kFailingRuns)}};
    dashboardOverviewAddIssue(card, "system.storage.sync_stalling", "warning",
                              (list.size() == 1 ? "Vault " : "Vaults ") + dashboardOverviewList(list) +
                                  (list.size() == 1 ? " stops" : " stop") + " before the end of every sync. Changes reach the upstream "
                                  "storage late or not at all.",
                              std::move(why), "vaults");
    if (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown") card.severity = "warning";
}

void addSyncStandsStillFinding(DashboardCardSummary& card, const std::vector<vh::diag::rules::Trouble>& buckets, const VaultNames& names) {
    if (buckets.empty()) return;
    std::vector<std::string> list;
    health::Why why;
    std::chrono::seconds longest{};
    const auto now = dashboardOverviewUnixTimestamp();
    for (const auto& b : buckets) {
        longest = std::max(longest, b.quiet);
        const auto name = dashboardOverviewNameOf(b.remote.vault_id, names, b.vault_name);
        if (const auto told = dashboardOverviewVaultName(b.remote.vault_id, name); list.empty() || list.back() != told) list.push_back(told);
        why.subjects.push_back(health::vaultSubject(b.remote.vault_id, "sync_stands_still", dashboardOverviewText(b.remote_name), name));
        why.subjects.back().at = static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(b.quiet.count());
    }
    why.evidence = {{.rule = "sync.stands_still", .label = "Since a running sync last moved anything",
                     .value = static_cast<double>(longest.count()), .unit = "seconds", .comparison = "gte",
                     .threshold = static_cast<double>(std::chrono::seconds(vh::diag::rules::kStandsStillAfter).count())}};
    dashboardOverviewAddIssue(card, "system.storage.sync_stands_still", "warning",
                              "The sync of " + std::string(list.size() == 1 ? "vault " : "vaults ") + dashboardOverviewList(list) +
                                  " runs but has moved nothing for " +
                                  dashboardOverviewFormatDuration(static_cast<std::uint64_t>(longest.count())) + ".",
                              std::move(why), "vaults");
    if (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown") card.severity = "warning";
}

void addBucketAheadFinding(DashboardCardSummary& card, const std::vector<vh::storage::bucket_ahead::Row>& buckets,
                           const VaultNames& names) {
    std::vector<unsigned int> restored, copied;   // vaults, each once
    health::Why why;
    for (const auto& b : buckets) {
        if (b.accepted()) continue;   // the next pass takes it in
        auto& of = b.moved() ? copied : restored;
        if (!of.empty() && of.back() == b.vault_id) continue;
        of.push_back(b.vault_id);
        why.subjects.push_back(health::vaultSubject(b.vault_id, b.moved() ? "changed_under_this_name" : "newer_than_this_server",
                                                    std::nullopt, dashboardOverviewNameOf(b.vault_id, names)));
        if (b.found_at > 0) why.subjects.back().at = static_cast<std::uint64_t>(b.found_at);
    }
    why.evidence = {health::anyOf("storage.bucket_ahead", "Buckets that wait for a decision", why.subjects.size())};
    const auto subject = [&names](const std::vector<unsigned int>& ids) {
        std::vector<std::string> list;
        for (const auto id : ids) list.push_back(dashboardOverviewVaultName(id, names));
        return (ids.size() == 1 ? "The bucket of vault " : "The buckets of vaults ") + dashboardOverviewList(list);
    };
    std::string message;
    if (!copied.empty())
        message = subject(copied) + (copied.size() == 1 ? " keeps" : " keep") + " changing under this server's name: another "
                  "server is running with a copy of this server's database. Switch one of the two off.";
    if (!restored.empty())
        message += (message.empty() ? "" : " ") + subject(restored) + (restored.size() == 1 ? " holds" : " hold") + " a newer "
                   "state than this server remembers, most likely because it was restored from an older backup.";
    if (message.empty()) return;
    dashboardOverviewAddIssue(card, "system.storage.bucket_ahead", "error",
                              message + " Nothing is written there until someone decides, once for all of them: vh vault remote "
                                        "catch-up all.",
                              std::move(why), "vaults");
    card.severity = "error";
}

void addOutsideChangesFinding(DashboardCardSummary& card, const std::vector<vh::db::query::sync::OutsideChange::Event>& events,
                              const VaultNames& names) {
    if (events.empty()) return;
    std::string text;
    health::Why why{.evidence = {health::anyOf("sync.outside_changes", "Changes to decide about", events.size())}};
    for (const auto& e : events) {
        why.subjects.push_back(health::vaultSubject(e.vault_id, e.let_go > 0 ? "versions_gone" : e.ends_at ? "versions_end" : "large_change",
                                                    health::counted(e.open, "file") + " to decide about",
                                                    dashboardOverviewNameOf(e.vault_id, names)));
        if (e.last_at > 0) why.subjects.back().at = static_cast<std::uint64_t>(e.last_at);
        text += (text.empty() ? "" : " ") + vh::sync::outside::describe(e, dashboardOverviewVaultName(e.vault_id, names), std::time(nullptr));
    }
    dashboardOverviewAddIssue(card, "system.storage.outside_changes", "warning",
                              text + " Decide on the Sync page, or with vh vault sync outside.", std::move(why), "vaults");
    if (card.severity == "healthy") card.severity = "warning";
}

void addLowDiskFinding(DashboardCardSummary& card, const std::optional<vh::trash::DiskState>& state) {
    if (!state || !state->warns()) return;
    health::Why why{.subjects = {{.kind = "disk", .id = "vaults", .reason = state->disk.full() ? "full" : state->disk.low() ? "low" : "was_low"}}};
    const health::Evidence free{.rule = "storage.disk_free", .label = "Free on this server's disk",
                                .value = static_cast<double>(state->disk.free), .unit = "bytes"};
    if (state->disk.full()) {
        why.evidence.push_back(free);
        why.evidence.back().comparison = "lte";
        why.evidence.back().threshold = static_cast<double>(state->disk.kept_free);
    } else if (state->disk.low()) {
        why.evidence.push_back(free);
        why.evidence.back().comparison = "lt";
        why.evidence.back().threshold = static_cast<double>(state->disk.low_below);
    }
    if (state->emptied_files > 0)
        why.evidence.push_back(health::anyOf("trash.emptied_early", "Files that left the trash early", state->emptied_files, std::nullopt,
                                             static_cast<std::uint64_t>(std::chrono::seconds(vh::trash::kTellFor).count())));
    dashboardOverviewAddIssue(card, "system.storage.low_disk", state->disk.full() ? "error" : "warning", vh::trash::describe(*state),
                              std::move(why), "disk");
    if (state->disk.full()) card.severity = "error";
    else if (state->disk.low() && card.severity == "healthy") card.severity = "warning";
}

void addLocalLimitFinding(DashboardCardSummary& card, const std::vector<vh::db::query::fs::LocalSpace::Unmet>& vaults,
                          const VaultNames& names) {
    if (vaults.empty()) return;
    std::string list;
    health::Why why;
    for (const auto& v : vaults) {
        const auto name = dashboardOverviewVaultName(v.vault_id, names);
        why.evidence.push_back({.rule = "storage.local_limit", .label = "Vault " + name + " on this disk",
                                .value = static_cast<double>(v.bytes), .unit = "bytes", .comparison = "gt",
                                .threshold = static_cast<double>(v.limit)});
        why.subjects.push_back(health::vaultSubject(v.vault_id, "over_local_limit", std::nullopt, dashboardOverviewNameOf(v.vault_id, names)));
        list += (list.empty() ? "" : "; ") + std::string("vault ") + name + " has " +
                units::sizeText(v.bytes) + " on this server with a limit of " +
                units::sizeText(v.limit);
    }
    // Nothing is at risk: the files stay because deleting them would not be safe, or because somebody keeps them. It leaves
    // the card's own severity alone.
    dashboardOverviewAddIssue(card, "system.storage.local_limit_unmet", "warning",
                              "More stays on this server's disk than its limit, as nothing else may be freed: " + list +
                                  ". vh fs free <vault> / lists what stays and why.", std::move(why), "vaults");
}

void addFilesLostFinding(DashboardCardSummary& card, const std::vector<vh::db::query::fs::LocalSpace::LostFile>& files,
                         const VaultNames& names) {
    if (files.empty()) return;
    std::map<uint32_t, vh::vault::local_space::Count> byVault;
    for (const auto& f : files) byVault[f.vault_id].add(f.size_bytes);
    std::string list;
    health::Why why{.evidence = {health::anyOf("storage.files_lost", "Files without content anywhere", files.size())}};
    for (const auto& [vault, count] : byVault) {
        why.subjects.push_back(health::vaultSubject(vault, "files_lost", health::counted(count.files, "file") + ", " +
                                                                             units::sizeText(count.bytes),
                                                    dashboardOverviewNameOf(vault, names)));
        list += (list.empty() ? "" : "; ") + health::counted(count.files, "file") + ", " +
                units::sizeText(count.bytes) + ", of vault " + dashboardOverviewVaultName(vault, names);
    }
    // Paths stay out of it: whoever sees the server's health need not see the vault.
    dashboardOverviewAddIssue(card, "system.storage.files_lost", "error",
                              "The content of files is neither on this server's disk nor in their bucket any more: " + list +
                                  ". Their objects were deleted or replaced in the bucket. Nothing was removed from the vault; "
                                  "vh fs keep show <vault> / lists them. A version the bucket kept, or another copy, can "
                                  "bring them back.", std::move(why), "vaults");
    card.severity = "error";
}

void addCloudStaysFinding(DashboardCardSummary& card, const std::vector<vh::vault::local_space::Stuck>& vaults,
                          const VaultNames& names) {
    if (vaults.empty()) return;
    std::string list;
    health::Why why;
    std::uint64_t staying = 0;
    for (const auto& v : vaults) {
        for (const auto& [reason, count] : v.stays) {
            staying += count.files;
            why.subjects.push_back(health::vaultSubject(v.vault_id, std::string(vh::vault::local_space::code(reason)),
                                                        health::counted(count.files, "file") + ", " +
                                                            units::sizeText(count.bytes),
                                                        dashboardOverviewNameOf(v.vault_id, names)));
        }
        list += (list.empty() ? "" : " ") + std::string("Vault ") + dashboardOverviewVaultName(v.vault_id, names) + ": ";
        bool first = true;
        for (const auto& [why, count] : v.stays) {
            list += (first ? "" : "; ") + health::counted(count.files, "file") + ", " +
                    units::sizeText(count.bytes) + ", as " + vh::vault::local_space::text({.why = why});
            first = false;
        }
        list += ".";
    }
    why.evidence = {health::anyOf("storage.cloud_stays", "Files that can't leave this disk", staying)};
    // Nothing is at risk, so the card's own severity stays.
    dashboardOverviewAddIssue(card, "system.storage.cloud_stays", "warning",
                              "Files that are to be stored in the cloud only stay on this server's disk. " + list +
                                  " vh fs store <vault> / lists them.", std::move(why), "vaults");
}

void addBucketFindings(DashboardCardSummary& card, const std::vector<uint32_t>& stopped,
                       const std::vector<vh::db::query::sync::BucketRule::Finding>& held,
                       const std::vector<vh::db::query::sync::BucketRule::Finding>& neverSent, const std::vector<uint32_t>& joined,
                       const VaultNames& names) {
    std::vector<std::string> parts;
    health::Why why;
    if (!stopped.empty()) {
        why.evidence = {health::anyOf("storage.bucket_stopped", "Buckets that aren't the same", stopped.size())};
        for (const auto v : stopped) {
            parts.push_back(dashboardOverviewVaultName(v, names));
            why.subjects.push_back(health::vaultSubject(v, "bucket_changed", std::nullopt, dashboardOverviewNameOf(v, names)));
        }
        card.severity = "error";
        dashboardOverviewAddIssue(card, "system.storage.bucket_stopped", "error",
                                  std::string(parts.size() == 1 ? "The bucket of vault " : "The buckets of vaults ") + dashboardOverviewList(parts) +
                                      (parts.size() == 1 ? " isn't the one it knew" : " aren't the ones they knew") +
                                      ": files that were there are gone, and Vaulthalla's own index with them. Syncing stopped, and "
                                      "nothing was removed here. Files that only the bucket had are lost. See which, then upload "
                                      "everything again or disconnect the bucket: vh vault sync bucket <vault>.", std::move(why), "vaults");
    }
    if (!held.empty()) {
        parts.clear();
        std::uint64_t files = 0;
        why = {};
        for (const auto& v : held) {
            files += v.files;
            parts.push_back(std::to_string(v.files) + " in vault " + dashboardOverviewVaultName(v.vault_id, names));
            why.subjects.push_back(health::vaultSubject(v.vault_id, "held", health::counted(v.files, "file"),
                                                        dashboardOverviewNameOf(v.vault_id, names)));
        }
        why.evidence = {health::anyOf("storage.files_unsent", "Files that wait", files)};
        dashboardOverviewAddIssue(card, "system.storage.files_unsent", "warning",
                                  "Files wait and aren't sent to their bucket: " + dashboardOverviewList(parts) +
                                      ". They changed on both sides, or the bucket's change couldn't be taken over. vh vault sync "
                                      "bucket <vault> says which and why.", std::move(why), "vaults");
    }
    if (!neverSent.empty()) {
        parts.clear();
        std::uint64_t files = 0;
        why = {};
        for (const auto& v : neverSent) {
            files += v.files;
            parts.push_back("vault " + dashboardOverviewVaultName(v.vault_id, names) + ": " + std::to_string(v.files) + " (" +
                            ::vh::units::sizeText(v.bytes) + ")");
            why.subjects.push_back(health::vaultSubject(v.vault_id, "never_sent", health::counted(v.files, "file") + ", " +
                                                                                      ::vh::units::sizeText(v.bytes),
                                                        dashboardOverviewNameOf(v.vault_id, names)));
        }
        why.evidence = {health::anyOf("storage.never_sent", "Files sent for the first time", files, std::nullopt, 7 * 86400)};
        dashboardOverviewAddIssue(card, "system.storage.never_sent", "warning",
                                  "Files were never sent to their bucket. They are being uploaded now. " + dashboardOverviewList(parts) + ".",
                                  std::move(why), "vaults");
    }
    if (!joined.empty()) {
        parts.clear();
        why = {.evidence = {health::anyOf("storage.server_joined", "Vaults another server joined", joined.size(), std::nullopt, 7 * 86400)}};
        for (const auto v : joined) {
            parts.push_back(dashboardOverviewVaultName(v, names));
            why.subjects.push_back(health::vaultSubject(v, "server_joined", std::nullopt, dashboardOverviewNameOf(v, names)));
        }
        dashboardOverviewAddIssue(card, "system.storage.server_joined", "warning",
                                  std::string("Another server joined ") + (parts.size() == 1 ? "vault " : "vaults ") + dashboardOverviewList(parts) +
                                      ". What is changed or deleted there happens here, too; what it deletes goes to the trash. vh vault "
                                      "sync info <vault> names the servers.", std::move(why), "vaults");
    }
}

void addOpaqueCopyBehindFinding(DashboardCardSummary& card, const std::vector<vh::db::query::mirror::BehindLink>& links,
                                const VaultNames& names) {
    if (links.empty()) return;
    const auto listOf = [&names](const std::vector<const vh::db::query::mirror::BehindLink*>& some, const bool reasons) {
        std::string list;
        for (std::size_t i = 0; i < some.size(); ++i)
            list += (i == 0 ? "" : i + 1 == some.size() ? " and " : ", ") + std::string("vault ") +
                    dashboardOverviewVaultName(some[i]->vault_id, names) + " (link " + std::to_string(some[i]->link_id) +
                    (reasons ? ", " + some[i]->reason.value_or("unknown") : std::string()) + ")";
        return (some.size() == 1 ? "The opaque copy of " : "The opaque copies of ") + list;
    };
    std::vector<const vh::db::query::mirror::BehindLink*> failed, behind;
    health::Why why;
    for (const auto& l : links) {
        (l.state == "failed" ? failed : behind).push_back(&l);
        why.subjects.push_back(health::vaultSubject(l.vault_id, l.reason ? l.reason : std::optional<std::string>(l.state),
                                                    "opaque copy, link " + std::to_string(l.link_id),
                                                    dashboardOverviewNameOf(l.vault_id, names)));
        if (l.behind_since > 0) why.subjects.back().at = static_cast<std::uint64_t>(l.behind_since);
    }
    if (!failed.empty()) why.evidence.push_back(health::anyOf("mirror.opaque_failed", "Opaque copies that failed", failed.size()));
    if (!behind.empty())
        why.evidence.push_back(health::anyOf("mirror.opaque_behind", "Opaque copies not current for more than a day", behind.size()));
    std::string message;
    if (!failed.empty())
        message = listOf(failed, true) + (failed.size() == 1 ? " has failed and is" : " have failed and are") +
                  " not retried until someone fixes the cause and syncs it (vh mirror opaque sync).";
    if (!behind.empty())
        message += (message.empty() ? "" : " ") + listOf(behind, false) + (behind.size() == 1 ? " has" : " have") +
                   " not been current for more than a day; publishing is retried.";
    const auto severity = failed.empty() ? "warning" : "error";
    dashboardOverviewAddIssue(card, "system.storage.opaque_copy_behind", severity, message, std::move(why), "vaults");
    if (!failed.empty()) card.severity = "error";
    else if (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown") card.severity = "warning";
}

void addOpaqueCopyRemovedFinding(DashboardCardSummary& card, const std::vector<vh::db::query::mirror::OpaqueLink>& links,
                                 const VaultNames& names) {
    if (links.empty()) return;
    std::string list;
    health::Why why{.evidence = {health::anyOf("mirror.opaque_removed", "Opaque copies removed by their host", links.size())}};
    for (const auto& l : links) {
        const auto detail = "link " + std::to_string(l.id) + ", linked server " + std::to_string(l.peer_id);
        if (l.vault_id) why.subjects.push_back(health::vaultSubject(*l.vault_id, "host_removed", detail,
                                                                     dashboardOverviewNameOf(*l.vault_id, names)));
        else why.subjects.push_back({.kind = "vault", .reason = "host_removed", .detail = detail});
    }
    for (std::size_t i = 0; i < links.size(); ++i)
        list += (i == 0 ? "" : i + 1 == links.size() ? " and " : ", ") +
                (links[i].vault_id ? "vault " + dashboardOverviewVaultName(*links[i].vault_id, names) : std::string("a deleted vault")) +
                " (link " + std::to_string(links[i].id) + ", linked server " + std::to_string(links[i].peer_id) + ")";
    const auto message = (links.size() == 1 ? "The opaque copy of " : "The opaque copies of ") + list +
                         (links.size() == 1 ? " was" : " were") +
                         " removed by the operator of the server that held it; nothing is published there any more. "
                         "Offer the vault again for a new copy (vh mirror opaque offer).";
    dashboardOverviewAddIssue(card, "system.storage.opaque_copy_removed", "error", message, std::move(why), "vaults");
    card.severity = "error";
}

void addAwsFindings(DashboardCardSummary& card, const vh::aws::Overview& aws) {
    const auto raise = [&card](const bool error) {
        if (error) card.severity = "error";
        else if (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown")
            card.severity = "warning";
    };
    const auto join = [](std::string& list, const std::string& one, const char* separator) {
        list += (list.empty() ? "" : separator) + one;
    };
    if (!aws.failing.empty()) {
        std::string message;
        bool unusable = false;
        health::Why why{.evidence = {health::anyOf("aws.sessions_failing", "AWS sign-ins that fail", aws.failing.size())}};
        for (const auto& status : aws.failing) {
            join(message, status.error, " ");
            unusable = unusable || !status.usable;
            why.subjects.push_back({.kind = "aws_credentials", .id = status.label, .reason = status.usable ? "renewal_failing" : "unavailable",
                                    .detail = dashboardOverviewText(status.error)});
            if (status.failing_since)
                why.subjects.back().at = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                                                        status.failing_since->time_since_epoch()).count());
        }
        dashboardOverviewAddIssue(card, "system.storage.aws_credentials_failing", unusable ? "error" : "warning", message,
                                  std::move(why), "vaults");
        raise(unusable);
    }

    std::string expiring;
    health::Why ending;
    const auto endsSoon = [&](const std::string& kind, const std::string& id, const vl::sigv4::TimePoint at, const std::chrono::days limit) {
        ending.subjects.push_back({.kind = kind, .id = id, .reason = at <= aws.now ? "expired" : "expiring"});
        ending.evidence.push_back({.rule = "aws.certificate_left", .label = "Time left of " + id,
                                   .value = static_cast<double>(std::chrono::duration_cast<std::chrono::seconds>(at - aws.now).count()),
                                   .unit = "seconds", .comparison = "lt",
                                   .threshold = static_cast<double>(std::chrono::seconds(limit).count())});
    };
    bool expired = false;
    const auto daysLeft = [&aws](const vl::sigv4::TimePoint at) {
        return std::chrono::duration_cast<std::chrono::days>(at - aws.now).count();
    };
    const auto when = [&](const vl::sigv4::TimePoint at) {
        expired = expired || at <= aws.now;
        return at <= aws.now ? std::string("has expired") : "expires in " + health::counted(static_cast<std::uint64_t>(daysLeft(at)), "day");
    };
    for (const auto& file : aws.files)
        if (file.expires - aws.now < vh::aws::kCertificateWarning) {
            endsSoon("certificate_file", file.path, file.expires, vh::aws::kCertificateWarning);
            join(expiring, "The certificate file " + file.path + " (" + file.label + ") " + when(file.expires) +
                               "; put a renewed one in its place.", " ");
        }
    if (aws.authority && aws.authority->not_after - aws.now < vh::aws::kAuthorityWarning) {
        endsSoon("certificate_authority", "this server's AWS certificate authority", aws.authority->not_after, vh::aws::kAuthorityWarning);
        join(expiring, "This server's AWS certificate authority " + when(aws.authority->not_after) +
                           "; replace it with vh aws authority rotate.", " ");
    }
    if (!expiring.empty()) {
        dashboardOverviewAddIssue(card, "system.storage.aws_certificate_expiring", expired ? "error" : "warning", expiring,
                                  std::move(ending), "vaults");
        raise(expired);
    }

    if (!aws.access_keys.empty()) {
        std::string list;
        health::Why why{.evidence = {health::anyOf("aws.access_keys", "AWS access keys in use", aws.access_keys.size())}};
        for (const auto& key : aws.access_keys) {
            join(list, key.label + " (" + key.convert + ")", ", ");
            why.subjects.push_back({.kind = "access_key", .id = key.label, .detail = key.convert});
        }
        // Advice, not a fault: it leaves the card's own severity alone.
        dashboardOverviewAddIssue(card, "system.storage.aws_access_keys", "warning",
                                  "Long-lived AWS access keys are in use. IAM Roles Anywhere is recommended; convert them: " +
                                      list + ".", std::move(why), "vaults");
    }
}

void addManagedPriceBotFindings(DashboardCardSummary& card, const vh::storage::s3::pricing::ManagedPriceBotStatus& bot) {
    if (!bot.supported || !bot.needed) return;
    const auto before = card.warnings.size();
    const bool cannotRun = bot.state == "not_installed" ||
                           (bot.state == "refused" && bot.refusal != "configuration") || !bot.upgrade_refused.empty();
    if (cannotRun) {
        const auto why = bot.state == "not_installed" || bot.state == "refused" ? bot.reason : bot.upgrade_refused;
        dashboardOverviewAddIssue(card, "system.pricing.price_bot_unavailable", "warning",
                                  "This server's own price bot cannot run" + (why.empty() ? std::string{} : ": " + why) +
                                      ". Under Full Sovereignty this server has no prices until it can.",
                                  {.evidence = {health::notSo("pricing.price_bot.runs", "Price bot can run")},
                                   .subjects = {{.kind = "service", .id = "price_bot",
                                                 .reason = bot.state == "refused" ? bot.refusal : bot.state == "not_installed" ? bot.state : "upgrade_refused",
                                                 .detail = dashboardOverviewText(why)}}});
    }
    if (bot.crash_finding)
        dashboardOverviewAddIssue(card, "system.pricing.price_bot_crashing", "warning",
                                  "This server's own price bot has crashed " + std::to_string(bot.consecutive_crashes) +
                                      " times in a row" + (bot.reason.empty() ? std::string{} : " (" + bot.reason + ")") +
                                      "; it is restarted after a growing delay.",
                                  {.evidence = {{.rule = "pricing.price_bot.crashes", .label = "Crashes in a row",
                                                 .value = static_cast<double>(bot.consecutive_crashes), .comparison = "gte",
                                                 .threshold = static_cast<double>(bot.crash_finding_after)}},
                                   .subjects = {{.kind = "service", .id = "price_bot", .reason = "crashing", .detail = dashboardOverviewText(bot.reason)}}});
    if (bot.state == "refused" && bot.refusal == "configuration")
        dashboardOverviewAddIssue(card, "system.pricing.price_bot_config_refused", "warning",
                                  "This server's own price bot refused its configuration (exit 78) and is not "
                                  "restarted until the executable or its configuration changes.",
                                  {.evidence = {health::notSo("pricing.price_bot.configuration", "Price bot accepts its configuration")},
                                   .subjects = {{.kind = "service", .id = "price_bot", .reason = "configuration", .detail = dashboardOverviewText(bot.reason)}}});
    if (card.warnings.size() != before &&
        (card.severity == "healthy" || card.severity == "info" || card.severity == "unknown"))
        card.severity = "warning";
}

}
