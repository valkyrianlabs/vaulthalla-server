#pragma once

#include "config/Config.hpp"
#include "storage/s3/pricing/PriceCatalog.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// The pricing source policy (#547, revised direction 2026-12-08): which publishers' catalogs a node may acquire and
// use. Acquisition (where prices come from), distribution (how signed catalogs travel) and authorization (which
// sources the operator permits) are kept apart; this is authorization, checked where a catalog is used as well as
// where it is fetched. Pure functions: no I/O, no clock.
namespace vh::storage::s3::pricing {

// The plain reasons pricing is not available, one place each.
inline constexpr std::string_view kPricingDisabledReason =
    "pricing is administratively disabled (pricing.enabled: false)";
inline constexpr std::string_view kPricingSourceUndecidedReason =
    "a pricing source has not been chosen (vh pricing source set sovereign|cloud-fallback, or the console's "
    "Settings > Price catalog)";
// INTERIM: Full Sovereignty with no independent publisher configured. The next change (the node's own supervised
// scraper) removes this message: keep it here and nowhere else.
inline constexpr std::string_view kNoIndependentSourceYetReason =
    "no independent price source is available on this node yet";

// "undecided" | "sovereign" | "sovereign_with_cloud_fallback" (status and ws spelling; config.yaml leaves undecided unset).
[[nodiscard]] std::string pricingPolicyName(config::PricingSourcePolicy policy);
// The CLI's and the API's answers: "sovereign", "cloud-fallback" or "sovereign_with_cloud_fallback". nullopt otherwise.
[[nodiscard]] std::optional<config::PricingSourcePolicy> parsePricingPolicyChoice(std::string_view value);
// "Full Sovereignty" | "Sovereignty with Cloud Fallback" | "Not chosen".
[[nodiscard]] std::string pricingPolicyLabel(config::PricingSourcePolicy policy);

// Whether a catalog published by `origin` may be used (or acquired) under `pricing`: never when administratively
// disabled or undecided; an independent publisher under either choice; the hosted catalog only under Cloud Fallback.
[[nodiscard]] bool catalogOriginAuthorized(const config::PricingConfig& pricing, CatalogOrigin origin);

// The reason no catalog may be used at all under `pricing` (disabled, undecided), or nullopt.
[[nodiscard]] std::optional<std::string> pricingPolicyBlocker(const config::PricingConfig& pricing);

// The origin of the configured remote source: independent when it has a configured key, hosted otherwise.
[[nodiscard]] CatalogOrigin remoteSourceOrigin(const config::StorageRatesApiConfig& api);

// Whether `url` is Vaulthalla Cloud's (a host under vaulthalla.cloud): Full Sovereignty never contacts one, whatever
// key it is configured with.
[[nodiscard]] bool isVaulthallaCloudUrl(std::string_view url);

// Health finding `system.pricing.source_undecided` (one per node): the policy is undecided, pricing is not
// administratively disabled, and the node has an S3 upstream.
[[nodiscard]] bool pricingSourceDecisionNeeded(const config::PricingConfig& pricing, bool hasS3Upstream);

// One candidate catalog for selection: who published it and how fresh its prices are.
struct CatalogFreshness {
    std::string publisher_id;
    std::optional<PriceTime> prices_retrieved_at;  // PriceCatalog::pricesRetrievedAt
    std::optional<PriceTime> generated_at;         // the manifest's publication time
};

// The freshest of several authorized catalogs: newest prices (retrieved_at), not newest publication; ties (and two
// unknowns) by generated_at; an unknown time loses to any known one; then the first. nullopt for none. The next
// changes add the node's own scraper and peers' catalogs as candidates.
[[nodiscard]] std::optional<std::size_t> selectFreshestCatalog(std::span<const CatalogFreshness> candidates);

// Rollback: whether `candidate` is older than `cached` from the same publisher (generated_at, then catalog_version).
[[nodiscard]] bool catalogOlderThan(const PriceCatalog& candidate, const PriceCatalog& cached);

} // namespace vh::storage::s3::pricing
