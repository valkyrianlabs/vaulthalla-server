#include "storage/s3/pricing/PriceProfileResolver.hpp"

#include "vault/model/APIKey.hpp"

namespace vh::storage::s3::pricing {

namespace {

// The price catalog's id for the vault's provider. First-class profiles name their own (costProfileId, which also
// keys request budgets). Backblaze B2 runs as a generic S3-compatible profile (no storage tiers, no request budgets),
// but the price bot publishes its rates, so the key's provider names it.
std::optional<std::string> catalogProviderId(const provider::Profile& profile, const vault::model::APIKey* key) {
    if (auto id = profile.costProfileId()) return id;
    if (key && key->provider == vault::model::S3Provider::BackblazeB2) return std::string{"backblaze-b2"};
    return std::nullopt;
}

std::optional<std::string> catalogStorageClass(const std::string& provider,
                                               const std::optional<provider::StorageTier>& tier) {
    const auto tierId = tier ? tier->id : std::string{"standard"};
    if (provider == "aws-s3") {
        if (tierId == "standard" || tierId.empty()) return "standard";
        if (tierId == "standard_ia") return "standard-ia";
        return std::nullopt;
    }

    if (provider == "cloudflare-r2") {
        if (tierId == "standard" || tierId.empty()) return "standard";
        if (tierId == "infrequent_access") return "infrequent-access";
        return std::nullopt;
    }

    // B2 has one storage class per account plan. Pay-as-you-go is "standard"; Overdrive is a sales contract that
    // nothing on the bucket reveals, so it is never assumed.
    if (provider == "backblaze-b2") {
        if (tierId == "standard" || tierId.empty()) return "standard";
        return std::nullopt;
    }

    return std::nullopt;
}

// Providers whose published rates are the same in every region carry a single "global" profile.
bool catalogPricesGlobally(const std::string& provider) {
    return provider == "cloudflare-r2" || provider == "backblaze-b2";
}

} // namespace

std::optional<std::string> priceBotStorageClassId(
    const provider::Profile& profile,
    const std::optional<provider::StorageTier>& tier) {
    const auto provider = profile.costProfileId();
    if (!provider) return std::nullopt;
    return catalogStorageClass(*provider, tier);
}

std::optional<PriceProfileTarget> resolvePriceProfileTarget(
    const provider::ProfilePtr& profile,
    const std::shared_ptr<vault::model::APIKey>& apiKey,
    const std::optional<provider::StorageTier>& tier) {
    if (!profile) return std::nullopt;
    const auto provider = catalogProviderId(*profile, apiKey.get());
    if (!provider) return std::nullopt;

    const auto storageClass = catalogStorageClass(*provider, tier);
    if (!storageClass) return std::nullopt;

    PriceProfileTarget target;
    target.provider = *provider;
    target.storage_class = *storageClass;

    if (catalogPricesGlobally(*provider)) target.region = "global";
    else {
        if (!apiKey || apiKey->region.empty()) return std::nullopt;
        target.region = apiKey->region;
    }

    return target;
}

std::string unpricedReason(const provider::ProfilePtr& profile, const std::shared_ptr<vault::model::APIKey>& apiKey,
                           const std::optional<provider::StorageTier>& tier) {
    if (profile && tier)
        if (const auto provider = catalogProviderId(*profile, apiKey.get());
            provider && !catalogStorageClass(*provider, tier))
            return "the price catalog has no price for storage tier " + tier->id + ": its cost is unknown";
    return "S3 provider has no price-bot profile";
}

} // namespace vh::storage::s3::pricing
