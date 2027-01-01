#include "stats/model/RetentionStats.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

namespace vh::stats::model {

namespace {

template <typename T>
nlohmann::json nullableRetentionValue(const std::optional<T>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}

std::uint64_t twiceDaysAsSeconds(const std::uint64_t days) {
    return days * 2 * 24 * 60 * 60;
}

}

std::vector<std::string> retentionSettingsMissing(const RetentionStats& stats) {
    std::vector<std::string> out;
    if (stats.syncEventRetentionDays == 0) out.emplace_back("sync.event_audit_retention_days");
    if (stats.syncEventMaxEntries == 0) out.emplace_back("sync.event_audit_max_entries");
    if (stats.auditLogRetentionDays == 0) out.emplace_back("auditing.trail.retention_days");
    if (stats.cacheExpiryDays == 0) out.emplace_back("caching.thumbnails.expiry_days");
    return out;
}

std::vector<RetentionConcern> retentionConcerns(const RetentionStats& stats) {
    if (!retentionSettingsMissing(stats).empty()) return {};
    std::vector<RetentionConcern> overdue, late;
    // Told from the first one on; overdue above `limit`.
    const auto check = [&](const char* id, const char* name, const char* label, const char* metric, const char* unit,
                           const std::uint64_t value, const std::uint64_t limit, const bool anyIsLate) {
        const bool over = value > limit;
        if (!over && (!anyIsLate || value == 0)) return;
        const health::Evidence evidence{.rule = std::string("retention.") + metric, .label = label, .metricKey = metric,
                                        .value = static_cast<double>(value), .unit = unit, .comparison = "gt",
                                        .threshold = over ? static_cast<double>(limit) : 0.0};
        (over ? overdue : late).push_back({.severity = over ? "error" : "warning", .evidence = evidence,
                                           .backlog = {.kind = "backlog", .id = id, .name = name,
                                                       .detail = health::describe(evidence)}});
    };
    check("trash", "Trash", "Files in the trash past their time", "overdue", "count", stats.trashedFilesPastRetentionCount, 100, true);
    check("trash", "Trash", "Trash past its time", "overdue_bytes", "bytes", stats.trashedBytesPastRetention, 1024ull * 1024 * 1024, false);
    check("sync_events", "Sync history", "Sync runs past their time", "sync_backlog", "count", stats.syncEventsPastRetentionCount,
          std::max<std::uint64_t>(1000, stats.syncEventMaxEntries / 10), true);
    check("audit_events", "Audit trail", "Audit events past their time", "audit_backlog", "count",
          stats.auditLogEntriesPastRetentionCount, 1000, true);
    check("preview_cache", "Preview cache", "Expired previews", "cache_expired", "count", stats.cacheEntriesExpired, 1000, true);
    // Above its limit until the next round is how the cache works. What was there before the last rounds would fit if they had run.
    if (stats.cacheMaxSizeBytes > 0 && stats.cacheBytesSettled > stats.cacheMaxSizeBytes) {
        const health::Evidence evidence{.rule = "retention.cache_bytes", .label = "Size of the previews from before the last cleanups",
                                        .value = static_cast<double>(stats.cacheBytesSettled), .unit = "bytes", .comparison = "gt",
                                        .threshold = static_cast<double>(stats.cacheMaxSizeBytes)};
        overdue.push_back({.severity = "error", .evidence = evidence,
                           .backlog = {.kind = "backlog", .id = "preview_cache", .name = "Preview cache",
                                       .detail = health::describe(evidence)}});
    }
    if (const auto limit = twiceDaysAsSeconds(stats.auditLogRetentionDays);
        stats.oldestAuditLogAgeSeconds && *stats.oldestAuditLogAgeSeconds > limit) {
        const health::Evidence evidence{.rule = "retention.audit_age", .label = "Age of the oldest audit event",
                                        .value = static_cast<double>(*stats.oldestAuditLogAgeSeconds), .unit = "seconds",
                                        .comparison = "gt", .threshold = static_cast<double>(limit)};
        overdue.push_back({.severity = "error", .evidence = evidence,
                           .backlog = {.kind = "backlog", .id = "audit_events", .name = "Audit trail",
                                       .detail = health::describe(evidence)}});
    }
    overdue.insert(overdue.end(), late.begin(), late.end());
    return overdue;
}

void RetentionStats::finalize() {
    if (!retentionSettingsMissing(*this).empty()) {
        cleanupStatus = "unknown";
        return;
    }
    const auto concerns = retentionConcerns(*this);
    cleanupStatus = concerns.empty() ? "healthy" : concerns.front().severity == "error" ? "overdue" : "warning";
}

void to_json(nlohmann::json& j, const RetentionStats& stats) {
    j = nlohmann::json{
        {"vault_id", nullableRetentionValue(stats.vaultId)},
        {"scope", stats.scope},
        {"cleanup_status", stats.cleanupStatus},
        {"trash_retention_days", stats.trashRetentionDays},
        {"trash_keep_seconds", stats.trashKeepSeconds},
        {"sync_event_retention_days", stats.syncEventRetentionDays},
        {"sync_event_max_entries", stats.syncEventMaxEntries},
        {"audit_log_retention_days", stats.auditLogRetentionDays},
        {"cache_expiry_days", stats.cacheExpiryDays},
        {"cache_max_size_bytes", stats.cacheMaxSizeBytes},
        {"trashed_files_count", stats.trashedFilesCount},
        {"trashed_bytes_total", stats.trashedBytesTotal},
        {"oldest_trashed_age_seconds", nullableRetentionValue(stats.oldestTrashedAgeSeconds)},
        {"trashed_files_past_retention_count", stats.trashedFilesPastRetentionCount},
        {"trashed_bytes_past_retention", stats.trashedBytesPastRetention},
        {"sync_events_total", stats.syncEventsTotal},
        {"sync_events_past_retention_count", stats.syncEventsPastRetentionCount},
        {"audit_log_entries_total", stats.auditLogEntriesTotal},
        {"oldest_audit_log_age_seconds", nullableRetentionValue(stats.oldestAuditLogAgeSeconds)},
        {"audit_log_entries_past_retention_count", stats.auditLogEntriesPastRetentionCount},
        {"share_access_events_total", stats.shareAccessEventsTotal},
        {"oldest_share_access_event_age_seconds", nullableRetentionValue(stats.oldestShareAccessEventAgeSeconds)},
        {"cache_entries_total", stats.cacheEntriesTotal},
        {"cache_bytes_total", stats.cacheBytesTotal},
        {"cache_eviction_candidates", stats.cacheEvictionCandidates},
        {"cache_entries_expired", stats.cacheEntriesExpired},
        {"checked_at", stats.checkedAt},
    };
}

}
