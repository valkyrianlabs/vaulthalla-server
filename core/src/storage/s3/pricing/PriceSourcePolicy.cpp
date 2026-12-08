#include "storage/s3/pricing/PriceSourcePolicy.hpp"

#include <algorithm>
#include <cctype>

namespace vh::storage::s3::pricing {
namespace {

std::string pspLower(const std::string_view value) {
    std::string out(value);
    std::ranges::transform(out, out.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

// a < b by an optional time: unknown is older than any known time.
bool pspOlder(const std::optional<PriceTime>& a, const std::optional<PriceTime>& b) {
    if (!a) return b.has_value();
    if (!b) return false;
    return *a < *b;
}

} // namespace

std::string pricingPolicyName(const config::PricingSourcePolicy policy) {
    const auto name = config::pricingSourcePolicyToString(policy);
    return name.empty() ? "undecided" : name;
}

std::optional<config::PricingSourcePolicy> parsePricingPolicyChoice(const std::string_view value) {
    const auto v = pspLower(value);
    if (v == "sovereign" || v == "full-sovereignty") return config::PricingSourcePolicy::Sovereign;
    if (v == "cloud-fallback" || v == "sovereign_with_cloud_fallback" || v == "sovereign-with-cloud-fallback")
        return config::PricingSourcePolicy::SovereignWithCloudFallback;
    return std::nullopt;
}

std::string pricingPolicyLabel(const config::PricingSourcePolicy policy) {
    switch (policy) {
        case config::PricingSourcePolicy::Sovereign: return "Full Sovereignty";
        case config::PricingSourcePolicy::SovereignWithCloudFallback: return "Sovereignty with Cloud Fallback";
        case config::PricingSourcePolicy::Undecided: break;
    }
    return "Not chosen";
}

bool catalogOriginAuthorized(const config::PricingConfig& pricing, const CatalogOrigin origin) {
    if (!pricing.enabled) return false;
    switch (pricing.source_policy) {
        case config::PricingSourcePolicy::Undecided: return false;
        case config::PricingSourcePolicy::Sovereign: return origin == CatalogOrigin::Independent;
        case config::PricingSourcePolicy::SovereignWithCloudFallback: return true;
    }
    return false;
}

std::optional<std::string> pricingPolicyBlocker(const config::PricingConfig& pricing) {
    if (!pricing.enabled) return std::string(kPricingDisabledReason);
    if (pricing.source_policy == config::PricingSourcePolicy::Undecided) return std::string(kPricingSourceUndecidedReason);
    return std::nullopt;
}

CatalogOrigin remoteSourceOrigin(const config::StorageRatesApiConfig& api) {
    return api.signature_public_key_path ? CatalogOrigin::Independent : CatalogOrigin::Hosted;
}

bool isVaulthallaCloudUrl(const std::string_view url) {
    auto rest = pspLower(url);
    if (const auto scheme = rest.find("://"); scheme != std::string::npos) rest = rest.substr(scheme + 3);
    rest = rest.substr(0, rest.find_first_of("/?#"));
    if (const auto at = rest.rfind('@'); at != std::string::npos) rest = rest.substr(at + 1);
    if (const auto colon = rest.find(':'); colon != std::string::npos) rest = rest.substr(0, colon);
    while (!rest.empty() && rest.back() == '.') rest.pop_back();
    constexpr std::string_view domain = "vaulthalla.cloud";
    return rest == domain || (rest.size() > domain.size() && rest.ends_with(domain) &&
                              rest[rest.size() - domain.size() - 1] == '.');
}

bool pricingSourceDecisionNeeded(const config::PricingConfig& pricing, const bool hasS3Upstream) {
    return pricing.enabled && pricing.source_policy == config::PricingSourcePolicy::Undecided && hasS3Upstream;
}

std::optional<std::size_t> selectFreshestCatalog(const std::span<const CatalogFreshness> candidates) {
    std::optional<std::size_t> best;
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        if (!best) {
            best = i;
            continue;
        }
        const auto& a = candidates[i];
        const auto& b = candidates[*best];
        if (pspOlder(b.prices_retrieved_at, a.prices_retrieved_at) ||
            (a.prices_retrieved_at == b.prices_retrieved_at && pspOlder(b.generated_at, a.generated_at)))
            best = i;
    }
    return best;
}

bool catalogOlderThan(const PriceCatalog& candidate, const PriceCatalog& cached) {
    const auto a = parsePriceCatalogTime(candidate.generated_at);
    const auto b = parsePriceCatalogTime(cached.generated_at);
    if (a != b) return pspOlder(a, b);
    return candidate.catalog_version < cached.catalog_version;
}

} // namespace vh::storage::s3::pricing
