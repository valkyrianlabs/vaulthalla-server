#pragma once

#include "diag/guess/Guess.hpp"
#include "diag/redact/Redactor.hpp"
#include "stats/model/OperationStats.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// What ops::diagnose reads that no other query has. Trusted: that layer authorizes.
namespace vh::db::query::health {

struct Diagnosis {
    // Every bucket in use by a vault that syncs, by its last finished sync; those that never finished one are left out.
    [[nodiscard]] static std::vector<::vh::diag::guess::Bucket> buckets();

    // What this server calls its vaults, buckets, accounts, groups, devices, servers and API keys, also those deleted lately.
    [[nodiscard]] static std::vector<std::pair<::vh::diag::redact::Kind, std::string>> names();

    // One row of `operations` (a number) or `share_upload` (a uuid).
    struct Operation {
        ::vh::stats::model::RecentOperationError row{};
        std::optional<std::uint32_t> vaultId{};
        std::optional<std::uint64_t> startedAt{}, endedAt{};
    };
    [[nodiscard]] static std::optional<Operation> operation(std::uint64_t id);
    [[nodiscard]] static std::optional<Operation> upload(const std::string& uuid);
};

}
