#include "storage/s3/pricing/PriceEstimate.hpp"

#include "config/Registry.hpp"
#include "log/Registry.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/s3/pricing/LocalEstimator.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceBotUsage.hpp"
#include "storage/s3/pricing/PriceProfileResolver.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"
#include "sync/model/Action.hpp"

#include <algorithm>
#include <cstdlib>
#include <nlohmann/json.hpp>
#include <sstream>

namespace vh::storage::s3::pricing {
namespace {

constexpr const char* kStorageForecastUnknown =
    "storage-at-rest monthly forecast omitted; estimate covers planned requests/transfers only";

// A figure priced from an expired catalog is never passed off as current: the note travels with the estimate into
// sync events, dry runs and the API.
std::string staleCatalogNote(const std::string& reason, const std::optional<std::int64_t>& ageSeconds) {
    std::string note = "priced from a stale price catalog";
    if (!reason.empty()) note += ": " + reason;
    if (ageSeconds) note += " (published " + std::to_string(*ageSeconds / 3600) + " hours ago)";
    return note + "; current provider prices may differ";
}

void appendIfMissing(std::vector<std::string>& values, const std::string& value) {
    if (std::ranges::find(values, value) == values.end()) values.push_back(value);
}

PriceEstimateReport unavailableFromTarget(
    const std::optional<PriceProfileTarget>& target,
    const std::string& reason) {
    if (!target) return PriceEstimateReport::unsupported(reason);
    return PriceEstimateReport::unavailable(*target, reason);
}

bool budgetConservativeResponseMatchesRequest(const EstimateResult& result) {
    return result.estimate_mode == "budget_conservative" &&
        result.free_tier_policy == "ignore_account_wide_free_tiers";
}

PriceEstimateReport reportFromEstimate(
    const PriceProfileTarget& target,
    const PriceCatalogProfileResult& catalog,
    const EstimateResult& estimate,
    const PriceEstimateMode requestedMode) {
    const auto& profile = catalog.profile;
    PriceEstimateReport report;
    report.available = true;
    report.supported = true;
    report.stale = catalog.stale;
    report.target = target;
    report.estimated_cost = estimate.estimated_cost;
    report.currency = estimate.currency;
    report.price_profile_id = profile.profile_id;
    report.catalog_version = profile.catalog_version;
    report.catalog_source = catalog.source.empty() ? kCatalogSourceDiskCache : catalog.source;
    report.catalog_verified = catalog.signature_verified;
    report.catalog_age_seconds = catalog.age_seconds;
    report.confidence_level = estimate.confidence_level.empty()
        ? profile.confidence_level
        : estimate.confidence_level;
    report.estimate_mode = estimate.estimate_mode.empty()
        ? toString(requestedMode)
        : estimate.estimate_mode;
    report.free_tier_policy = estimate.free_tier_policy;
    report.free_tiers_applied = estimate.free_tiers_applied;
    report.unknowns = estimate.unknowns;
    appendIfMissing(report.unknowns, kStorageForecastUnknown);
    for (const auto& note : catalog.notes) appendIfMissing(report.unknowns, note);
    if (catalog.stale)
        report.unknowns.insert(report.unknowns.begin(), staleCatalogNote(catalog.stale_reason, report.catalog_age_seconds));
    report.breakdown = estimate.breakdown;
    return report;
}

} // namespace

PriceEstimateReport estimatePlannedS3Sync(
    const vh::storage::CloudEngine& engine,
    const vh::sync::model::S3CostEstimate& s3Estimate,
    const PriceEstimateOptions options,
    IPriceCatalogStore* catalogStore) {
    return estimatePlannedS3Sync(
        priceSubjectOf(engine),
        s3Estimate, options, catalogStore);
}

PriceSubject priceSubjectOf(const CloudEngine& engine) {
    return {.profile = engine.s3ProviderProfile(), .key = engine.s3ApiKey(), .tier = engine.resolvedStorageTier(),
            .write_tiers = engine.directoryTierChoices()};
}

PriceEstimateReport estimatePlannedS3Sync(
    const PriceSubject& subject,
    const vh::sync::model::S3CostEstimate& s3Estimate,
    const PriceEstimateOptions options,
    IPriceCatalogStore* catalogStore) {
    const auto& pricing = config::Registry::get().pricing;
    // The administrative switch: no estimate at all, never a zero. A configured enforce budget still refuses (it
    // cannot be evaluated), so nothing fails open. options.disabled is one run's --no-pricing.
    if (!pricing.enabled) return PriceEstimateReport::unsupported(std::string(kPricingDisabledReason));
    if (options.disabled) return PriceEstimateReport::unsupported("pricing skipped for this run (--no-pricing)");

    if (!options.storage_tier_override && !subject.write_tiers.empty() &&
        (s3Estimate.put_requests || s3Estimate.copy_requests || s3Estimate.planned_upload_bytes)) {
        auto single = subject;
        single.write_tiers.clear();
        const auto priced = [](const PriceEstimateReport& r) { return r.supported && r.available; };
        auto dearest = estimatePlannedS3Sync(single, s3Estimate, options, catalogStore);
        for (const auto& tier : subject.write_tiers) {
            if (!priced(dearest)) break;
            single.tier = tier;
            auto report = estimatePlannedS3Sync(single, s3Estimate, options, catalogStore);
            if (!priced(report) || std::strtod(report.estimated_cost.c_str(), nullptr) >
                                       std::strtod(dearest.estimated_cost.c_str(), nullptr))
                dearest = std::move(report);
        }
        return dearest;
    }

    const auto tier = options.storage_tier_override
        ? options.storage_tier_override
        : subject.tier;
    const auto target = resolvePriceProfileTarget(
        subject.profile,
        subject.key,
        tier);
    if (!target)
        return PriceEstimateReport::unsupported(unpricedReason(subject.profile, subject.key, tier));

    auto ratedEstimate = s3Estimate;
    if (options.mode == PriceEstimateMode::BudgetConservative)
        ratedEstimate.put_requests += ratedEstimate.multipart_retry_requests;
    const auto usage = toPriceBotUsageInput(ratedEstimate, tier);

    // Resolution and estimates are local, from the verified catalog; the lookup never waits on the network.
    std::shared_ptr<PriceCatalogStore> shared;
    if (!catalogStore) shared = sharedPriceCatalog();
    auto& store = catalogStore ? *catalogStore : static_cast<IPriceCatalogStore&>(*shared);
    const auto profileResult = store.getProfile(*target, options.force_refresh);
    if (!profileResult.ok) {
        log::Registry::sync()->warn(
            "[PriceCatalog] Profile unavailable for {}: {}",
            target->profileId(),
            profileResult.error);
        return unavailableFromTarget(target, profileResult.error);
    }

    const auto estimateResult = LocalEstimator{}.estimate(
        profileResult.profile,
        usage,
        {.mode = options.mode, .apply_free_tiers = options.mode != PriceEstimateMode::BudgetConservative});
    if (options.mode == PriceEstimateMode::BudgetConservative &&
        !budgetConservativeResponseMatchesRequest(estimateResult)) {
        return unavailableFromTarget(
            target,
            "local estimator did not return a budget-conservative free-tier policy");
    }

    return reportFromEstimate(*target, profileResult, estimateResult, options.mode);
}

std::string formatPriceEstimateForLog(const PriceEstimateReport& report) {
    if (!report.supported) return "pricing skipped: " + report.unavailable_reason;
    if (!report.available) return "pricing unavailable for " + report.target.profileId() + ": " + report.unavailable_reason;

    std::ostringstream out;
    out << "estimated_cost=" << report.estimated_cost << ' ' << report.currency
        << " profile=" << report.price_profile_id
        << " catalog=" << report.catalog_version
        << " source=" << (report.catalog_source.empty() ? "unknown" : report.catalog_source)
        << " verified=" << (report.catalog_verified ? "true" : "false")
        << " age_seconds=" << (report.catalog_age_seconds ? std::to_string(*report.catalog_age_seconds) : std::string("unknown"))
        << " confidence=" << report.confidence_level
        << " mode=" << (report.estimate_mode.empty() ? "unknown" : report.estimate_mode)
        << " free_tier_policy=" << (report.free_tier_policy.empty() ? "unknown" : report.free_tier_policy)
        << " stale=" << (report.stale ? "true" : "false")
        << " unknowns=" << report.unknowns.size();
    return out.str();
}

std::string formatPriceEstimateForDryRun(
    const PriceEstimateReport& report,
    const std::string_view label) {
    std::ostringstream out;
    out << "  " << label << ":\n";
    if (!report.supported) {
        out << "    Status: skipped (" << report.unavailable_reason << ")";
        return out.str();
    }
    if (!report.available) {
        out << "    Status: unavailable (" << report.unavailable_reason << ")\n"
            << "    Profile: " << report.target.profileId();
        return out.str();
    }

    out << "    Estimated cost: " << report.estimated_cost << ' ' << report.currency
        << (report.stale ? " (STALE: from an expired price catalog; not current prices)" : "")
        << "\n"
        << "    Profile: " << report.price_profile_id << "\n"
        << "    Catalog: " << (report.catalog_version.empty() ? "unknown" : report.catalog_version) << "\n"
        << "    Catalog source: " << (report.catalog_source.empty() ? "unknown" : report.catalog_source) << "\n"
        << "    Catalog verified: " << (report.catalog_verified ? "yes" : "no") << "\n"
        << "    Catalog age seconds: "
        << (report.catalog_age_seconds ? std::to_string(*report.catalog_age_seconds) : std::string("unknown")) << "\n"
        << "    Confidence: " << (report.confidence_level.empty() ? "unknown" : report.confidence_level) << "\n"
        << "    Mode: " << (report.estimate_mode.empty() ? "unknown" : report.estimate_mode) << "\n"
        << "    Free tier policy: "
        << (report.free_tier_policy.empty() ? "unknown" : report.free_tier_policy) << "\n"
        << "    Free tiers applied: "
        << (report.free_tiers_applied ? (*report.free_tiers_applied ? "yes" : "no") : "unknown")
        << "\n"
        << "    Stale cache: " << (report.stale ? "yes" : "no") << "\n"
        << "    Unknowns: " << report.unknowns.size();
    if (!report.unknowns.empty()) out << " (" << report.unknowns.front() << ")";
    return out.str();
}

} // namespace vh::storage::s3::pricing
