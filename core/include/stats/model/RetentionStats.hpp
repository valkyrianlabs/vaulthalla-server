#pragma once

#include "health/Evidence.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace vh::stats::model {

struct RetentionStats {
    std::optional<std::uint32_t> vaultId;
    std::string scope = "system";
    std::string cleanupStatus = "unknown";

    std::uint64_t trashRetentionDays = 0;     // rounded up
    std::uint64_t trashKeepSeconds = 0;       // 0: no trash
    std::uint64_t syncEventRetentionDays = 0;
    std::uint64_t syncEventMaxEntries = 0;
    std::uint64_t auditLogRetentionDays = 0;
    std::uint64_t cacheExpiryDays = 0;
    std::uint64_t cacheMaxSizeBytes = 0;

    std::uint64_t trashedFilesCount = 0;
    std::uint64_t trashedBytesTotal = 0;
    std::optional<std::uint64_t> oldestTrashedAgeSeconds;
    std::uint64_t trashedFilesPastRetentionCount = 0;
    std::uint64_t trashedBytesPastRetention = 0;

    // "Past retention" and "expired": so long past their time that a cleanup should have taken them (RetentionStats.cpp,
    // cleanupGraceSeconds; the trash has a day). What merely waits for the next cleanup isn't counted.
    std::uint64_t syncEventsTotal = 0;
    std::uint64_t syncEventsPastRetentionCount = 0;

    std::uint64_t auditLogEntriesTotal = 0;
    std::optional<std::uint64_t> oldestAuditLogAgeSeconds;
    std::uint64_t auditLogEntriesPastRetentionCount = 0;

    std::uint64_t shareAccessEventsTotal = 0;
    std::optional<std::uint64_t> oldestShareAccessEventAgeSeconds;

    std::uint64_t cacheEntriesTotal = 0;
    std::uint64_t cacheBytesTotal = 0;
    std::uint64_t cacheEvictionCandidates = 0;
    std::uint64_t cacheEntriesExpired = 0;
    std::uint64_t cacheBytesSettled = 0;      // of previews that are there since before the last cleanups; not in to_json

    std::uint64_t checkedAt = 0;

    void finalize();
};

// One backlog that is past its time: the one rule behind cleanup_status and the retention findings.
struct RetentionConcern {
    std::string severity;        // "error" (overdue) or "warning"
    health::Evidence evidence;
    health::Subject backlog;
};
// The errors first. Empty while a setting it needs is missing (retentionSettingsMissing).
[[nodiscard]] std::vector<RetentionConcern> retentionConcerns(const RetentionStats& stats);
// The retention settings that are zero, by their name in config.yaml.
[[nodiscard]] std::vector<std::string> retentionSettingsMissing(const RetentionStats& stats);

void to_json(nlohmann::json& j, const RetentionStats& stats);

}
