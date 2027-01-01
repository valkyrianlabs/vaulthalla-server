#pragma once

#include "diag/Failure.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

namespace vh::stats::model {

struct RecentOperationError {
    std::string source;              // operation | share_upload: the table of the row
    std::string id{};                // the row's id there
    std::string operation;
    std::string status;
    std::string target;
    std::string path;
    std::optional<std::string> error;
    std::optional<std::uint64_t> occurredAt;
    std::optional<diag::Failure> failure{};   // why, as data; none: an older row, or a cancelled one
};

// One that has not moved for OperationStats::staleThresholdSeconds.
struct StalledOperation {
    std::string source;              // as RecentOperationError's
    std::string id;
    std::string operation;
    std::string vaultName;
    std::uint64_t bytesExpected = 0, bytesReceived = 0;   // of an upload
    std::optional<std::uint64_t> startedAt;
    std::uint32_t vaultId = 0;       // 0: none
};

struct OperationStats {
    std::optional<std::uint32_t> vaultId;
    std::string scope = "system";
    std::string overallStatus = "healthy";
    std::uint64_t staleThresholdSeconds = 900;

    std::uint64_t pendingOperations = 0;
    std::uint64_t inProgressOperations = 0;
    std::uint64_t failedOperations24h = 0;
    std::uint64_t cancelledOperations24h = 0;
    std::uint64_t stalledOperations = 0;
    std::optional<std::uint64_t> oldestPendingOperationAgeSeconds;
    std::optional<std::uint64_t> oldestInProgressOperationAgeSeconds;

    std::map<std::string, std::uint64_t> operationsByType{
        {"move", 0},
        {"copy", 0},
        {"rename", 0},
    };
    std::map<std::string, std::uint64_t> operationsByStatus{
        {"pending", 0},
        {"in_progress", 0},
        {"success", 0},
        {"error", 0},
        {"cancelled", 0},
    };

    std::uint64_t activeShareUploads = 0;
    std::uint64_t stalledShareUploads = 0;
    std::uint64_t failedShareUploads24h = 0;
    std::uint64_t uploadBytesExpectedActive = 0;
    std::uint64_t uploadBytesReceivedActive = 0;
    std::optional<std::uint64_t> oldestActiveUploadAgeSeconds;

    std::vector<RecentOperationError> recentOperationErrors;   // the latest eight of any time, cancelled ones too
    // Whole system only, not in the JSON: the newest eight of those failedOperations24h and failedShareUploads24h count.
    std::vector<RecentOperationError> recentFailures{};
    // Whole system only, not in the JSON: the oldest eight of those stalledOperations and stalledShareUploads count.
    std::vector<StalledOperation> stalledNow{};
    std::uint64_t checkedAt = 0;

    void finalize();
};

void to_json(nlohmann::json& j, const RecentOperationError& error);
void to_json(nlohmann::json& j, const OperationStats& stats);

}
