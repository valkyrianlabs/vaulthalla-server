#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace vh::storage::s3::provider {

struct StorageTier {
    std::string id;
    std::string display_name;
    std::optional<std::string> wire_class;
    bool selectable{false};
    bool immediate_read{true};
    bool retrieval_fee_possible{false};
    std::optional<unsigned int> minimum_storage_duration_days;
    std::optional<std::uint64_t> minimum_billable_object_size_bytes;
    // Archive tiers (immediate_read false): how long a restore takes, by retrieval tier, and the metadata the provider
    // bills on top of every object.
    std::string standard_retrieval;
    std::string bulk_retrieval;
    std::optional<std::uint64_t> billed_overhead_bytes;
    // Anything else to know before choosing it, as one plain sentence.
    std::string note;
};

struct TierResolution {
    bool ok{false};
    std::optional<StorageTier> resolved;
    std::optional<std::string> normalized_id;
    std::string error;
};

[[nodiscard]] std::string trimStorageTierValue(const std::string& value);
[[nodiscard]] std::string normalizeTierAliasKey(const std::string& value);
[[nodiscard]] bool containsControlCharacter(const std::string& value);
[[nodiscard]] bool isProviderDefaultTierValue(const std::string& value);

// What choosing the tier means, in one plain sentence each: a paid restore and its delay before any read (archive
// tiers), retrieval fees, the minimum storage duration and size. Empty for a tier with none of them.
[[nodiscard]] std::vector<std::string> tierConditions(const StorageTier& tier);
// A provider's tiers with their conditions, one tier per paragraph ("" without tiers): the --help of a tier prompt.
[[nodiscard]] std::string describeTiers(const std::vector<StorageTier>& tiers);

} // namespace vh::storage::s3::provider
