#include "storage/s3/provider/Aws.hpp"

#include "units/Size.hpp"
#include <algorithm>
#include <map>
#include <utility>

namespace vh::storage::s3::provider {

RequestMutation storageClassMutation(RequestOperation operation, const std::optional<StorageTier>& vaultTier);

namespace {

constexpr std::uint64_t kAwsMinimumBilledBytes = 128ull * 1024ull;
constexpr std::uint64_t kAwsArchiveOverheadBytes = 40ull * 1024ull;

StorageTier awsMakeTier(
    std::string id,
    std::string displayName,
    std::string wireClass,
    const bool retrievalFeePossible,
    const std::optional<unsigned int> minimumDuration = std::nullopt,
    const std::optional<std::uint64_t> minimumSize = std::nullopt) {
    StorageTier tier;
    tier.id = std::move(id);
    tier.display_name = std::move(displayName);
    tier.wire_class = std::move(wireClass);
    tier.selectable = true;
    tier.immediate_read = true;
    tier.retrieval_fee_possible = retrievalFeePossible;
    tier.minimum_storage_duration_days = minimumDuration;
    tier.minimum_billable_object_size_bytes = minimumSize;
    return tier;
}

// A class whose objects can't be read until RestoreObject has made a temporary copy.
StorageTier awsMakeArchiveTier(
    std::string id,
    std::string displayName,
    std::string wireClass,
    const unsigned int minimumDuration,
    std::string standardRetrieval,
    std::string bulkRetrieval) {
    auto tier = awsMakeTier(std::move(id), std::move(displayName), std::move(wireClass), true, minimumDuration);
    tier.immediate_read = false;
    tier.standard_retrieval = std::move(standardRetrieval);
    tier.bulk_retrieval = std::move(bulkRetrieval);
    tier.billed_overhead_bytes = kAwsArchiveOverheadBytes;
    return tier;
}

// Minimum durations, minimum billable sizes and the 40 KB per archived object: "Comparing the Amazon S3 storage
// classes", https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html (read 2026-12-22).
// Retrieval times: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects-retrieval-options.html.
// EXPRESS_ONEZONE needs a directory bucket and REDUCED_REDUNDANCY is one AWS advises against: neither is offered.
std::vector<StorageTier> awsTiers() {
    auto oneZone = awsMakeTier("onezone_ia", "S3 One Zone-IA", "ONEZONE_IA", true, 30, kAwsMinimumBilledBytes);
    oneZone.note = "Kept in one Availability Zone: it is lost if that zone is. Not for the only copy of a file.";
    auto tiering = awsMakeTier("intelligent_tiering", "S3 Intelligent-Tiering", "INTELLIGENT_TIERING", false);
    tiering.note = "The provider bills a monthly monitoring fee for every file of " + units::sizeText(kAwsMinimumBilledBytes) +
                   " or more. Files are read at once "
                   "unless the bucket has the optional archive access tiers turned on.";
    return {
        awsMakeTier("standard", "S3 Standard", "STANDARD", false),
        awsMakeTier("standard_ia", "S3 Standard-IA", "STANDARD_IA", true, 30, kAwsMinimumBilledBytes),
        std::move(oneZone),
        std::move(tiering),
        awsMakeTier("glacier_ir", "S3 Glacier Instant Retrieval", "GLACIER_IR", true, 90, kAwsMinimumBilledBytes),
        awsMakeArchiveTier("glacier", "S3 Glacier Flexible Retrieval", "GLACIER", 90, "3 to 5 hours", "5 to 12 hours"),
        awsMakeArchiveTier("deep_archive", "S3 Glacier Deep Archive", "DEEP_ARCHIVE", 180, "up to 12 hours",
                           "up to 48 hours")
    };
}

// Other spellings of a tier id, as normalizeTierAliasKey leaves them (lower case, '-' as '_').
std::string awsTierIdOf(const std::string& normalized) {
    static const std::map<std::string, std::string> aliases{
        {"one_zone_ia", "onezone_ia"},
        {"one_zone_infrequent_access", "onezone_ia"},
        {"standard_infrequent_access", "standard_ia"},
        {"int_tiering", "intelligent_tiering"},
        {"glacier_instant", "glacier_ir"},
        {"glacier_instant_retrieval", "glacier_ir"},
        {"glacier_flexible", "glacier"},
        {"glacier_flexible_retrieval", "glacier"},
        {"glacier_deep_archive", "deep_archive"},
    };
    const auto it = aliases.find(normalized);
    return it == aliases.end() ? normalized : it->second;
}

TierResolution awsOkUnset() {
    TierResolution resolution;
    resolution.ok = true;
    return resolution;
}

TierResolution awsErrorResolution(std::string error) {
    TierResolution resolution;
    resolution.ok = false;
    resolution.error = std::move(error);
    return resolution;
}

TierResolution awsOkResolved(const StorageTier& tier) {
    TierResolution resolution;
    resolution.ok = true;
    resolution.resolved = tier;
    resolution.normalized_id = tier.id;
    return resolution;
}

} // namespace

std::string AwsProfile::id() const {
    return "aws-s3";
}

std::string AwsProfile::displayName() const {
    return "AWS S3";
}

SupportLevel AwsProfile::supportLevel() const {
    return SupportLevel::FirstClass;
}

std::vector<StorageTier> AwsProfile::storageTiers() const {
    return awsTiers();
}

TierResolution AwsProfile::normalizeStorageTier(const std::optional<std::string>& requested) const {
    if (!requested) return awsOkUnset();
    if (containsControlCharacter(*requested))
        return awsErrorResolution("invalid storage tier value: contains control characters");
    if (isProviderDefaultTierValue(*requested)) return awsOkUnset();

    const auto tierId = awsTierIdOf(normalizeTierAliasKey(*requested));
    const auto tiers = awsTiers();
    const auto it = std::ranges::find_if(tiers, [&](const StorageTier& tier) {
        return tier.id == tierId && tier.selectable;
    });
    if (it == tiers.end()) {
        std::string known;
        for (const auto& tier : tiers) known += (known.empty() ? "" : ", ") + tier.id;
        return awsErrorResolution("storage tier '" + trimStorageTierValue(*requested) +
                                  "' is not one AWS S3 vaults can use; choose one of: " + known);
    }

    return awsOkResolved(*it);
}

RequestMutation AwsProfile::requestMutation(
    const RequestOperation operation,
    const std::optional<StorageTier>& vaultTier) const {
    return storageClassMutation(operation, vaultTier);
}

std::optional<std::string> AwsProfile::costProfileId() const {
    return "aws-s3";
}

} // namespace vh::storage::s3::provider
