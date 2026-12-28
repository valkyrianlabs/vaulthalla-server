#include "storage/s3/pricing/PriceBudget.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/pricing/PriceBotModels.hpp"
#include "storage/s3/pricing/PriceBotUsage.hpp"
#include "storage/s3/pricing/GatewayPriceEstimate.hpp"
#include "storage/s3/pricing/LocalEstimator.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceProfileResolver.hpp"
#include "../helpers/recovery_pricing.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "storage/CloudEngine.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/APIKey.hpp"
#include "vault/model/S3Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <vector>

namespace {

nlohmann::json r2StandardProfile();
nlohmann::json r2InfrequentAccessProfile();

class RecordingCatalogStore final : public vh::storage::s3::pricing::IPriceCatalogStore {
public:
    std::vector<vh::storage::s3::pricing::PriceProfileTarget> targets;

    vh::storage::s3::pricing::PriceCatalogProfileResult getProfile(
        const vh::storage::s3::pricing::PriceProfileTarget& target,
        bool) override {
        targets.push_back(target);
        vh::storage::s3::pricing::PriceCatalogProfileResult result;
        result.ok = true;
        result.source = "recording-catalog";
        result.profile = vh::storage::s3::pricing::RatingProfile::parse(
            target.storage_class == "infrequent-access"
                ? r2InfrequentAccessProfile()
                : r2StandardProfile());
        return result;
    }
};

std::shared_ptr<vh::vault::model::APIKey> priceKey(
    const vh::vault::model::S3Provider provider,
    std::string region = "us-east-1") {
    return std::make_shared<vh::vault::model::APIKey>(
        1,
        "pricing",
        provider,
        "ABCDEFGHIJKLMNOPQRST",
        "ABCDEFGHIJKLMNOPQRSTABCDEFGHIJKLMNOPQRST",
        std::move(region),
        "https://s3.example.com");
}

nlohmann::json minimalProfile(
    const std::string& provider,
    const std::string& region,
    const std::string& storageClass) {
    return {
        {"schema_version", "1.0"},
        {"kind", "vaulthalla.rating_profile"},
        {"profile_id", provider + "/" + region + "/" + storageClass},
        {"catalog_version", "fixture-catalog"},
        {"provider", {{"id", provider}, {"display_name", provider}, {"api_family", "s3-compatible"}}},
        {"scope", {{"region", region}, {"storage_class", storageClass}, {"currency", "USD"}}},
        {"confidence", {{"level", "high"}, {"score", "0.90"}, {"reasons", nlohmann::json::array()}, {"unknowns", nlohmann::json::array()}}},
        {"operation_map", nlohmann::json::object()},
        {"meters", nlohmann::json::object()},
        {"storage_rules", nlohmann::json::array()},
        {"provenance", nlohmann::json::object()},
        {"integrity", {{"content_sha256", ""}, {"signature_alg", "Ed25519"}, {"signature_ref", ""}}}
    };
}

nlohmann::json meter(
    const std::string& meterKey,
    const std::string& meterType,
    const std::string& unit,
    const std::string& billingUnit,
    const std::string& rate,
    const std::string& rateUnit,
    const std::string& roundingRule = "none",
    const std::optional<std::string>& freeTierAmount = std::nullopt,
    const std::optional<std::string>& freeTierUnit = std::nullopt,
    nlohmann::json rules = nlohmann::json::object()) {
    nlohmann::json out = {
        {"meter_key", meterKey},
        {"meter_type", meterType},
        {"unit", unit},
        {"billing_unit", billingUnit},
        {"rounding_rule", roundingRule},
        {"free_tier_scope", freeTierAmount ? "account_month" : "none"},
        {"rules", std::move(rules)},
        {"tiers", nlohmann::json::array({{
            {"rate", rate},
            {"rate_unit", rateUnit},
            {"tier_start", "0"}
        }})}
    };
    if (freeTierAmount) out["free_tier_amount"] = *freeTierAmount;
    if (freeTierUnit) out["free_tier_unit"] = *freeTierUnit;
    return out;
}

nlohmann::json opMap(const std::string& meterKey, const std::string& multiplier = "1") {
    return {{"meter_key", meterKey}, {"multiplier", multiplier}, {"rules", nlohmann::json::object()}};
}

nlohmann::json r2StandardProfile() {
    auto profile = minimalProfile("cloudflare-r2", "global", "standard");
    profile["meters"] = {
        {"egress", meter("egress", "egress_bytes", "byte", "gb", "0", "gb")},
        {"free_operations", meter("free_operations", "request", "operation", "", "0", "operation")},
        {"request_class_a", meter("request_class_a", "request", "operation", "million_operations", "4.50", "million_operations", "ceil_to_billing_unit", "1", "million_operations")},
        {"request_class_b", meter("request_class_b", "request", "operation", "million_operations", "0.36", "million_operations", "ceil_to_billing_unit", "10", "million_operations")},
        {"storage", meter("storage", "storage_byte_hours", "byte_hour", "gb_month", "0.015", "gb_month", "ceil_to_billing_unit", "10", "gb_month")}
    };
    profile["operation_map"] = {
        {"PutObject", opMap("request_class_a")},
        {"CopyObject", opMap("request_class_a")},
        {"ListObjectsV2", opMap("request_class_a")},
        {"GetObject", opMap("request_class_b")},
        {"HeadObject", opMap("request_class_b")},
        {"DeleteObject", opMap("free_operations")}
    };
    return profile;
}

nlohmann::json r2InfrequentAccessProfile() {
    auto profile = minimalProfile("cloudflare-r2", "global", "infrequent-access");
    profile["meters"] = {
        {"retrieval", meter("retrieval", "retrieval_bytes", "byte", "gb", "0.01", "gb")},
        {"storage", meter("storage", "storage_byte_hours", "byte_hour", "gb_month", "0.01", "gb_month", "ceil_to_billing_unit")},
    };
    profile["storage_rules"] = nlohmann::json::array({{{"minimum_storage_duration_days", 30}}});
    return profile;
}

nlohmann::json awsStandardProfile() {
    auto profile = minimalProfile("aws-s3", "us-east-1", "standard");
    profile["meters"] = {
        {"free_operations", meter("free_operations", "request", "operation", "", "0", "operation")},
        {"request_read", meter("request_read", "request", "operation", "request_1000", "0.0004", "request_1000")},
        {"request_write", meter("request_write", "request", "operation", "request_1000", "0.005", "request_1000")},
        {"storage", meter("storage", "storage_byte_hours", "byte_hour", "gb_month", "0.023", "gb_month")}
    };
    profile["operation_map"] = {
        {"PutObject", opMap("request_write")},
        {"ListObjectsV2", opMap("request_write")},
        {"GetObject", opMap("request_read")},
        {"HeadObject", opMap("request_read")},
        {"DeleteObject", opMap("free_operations")}
    };
    return profile;
}

nlohmann::json awsStandardIaProfile() {
    auto profile = minimalProfile("aws-s3", "us-east-1", "standard-ia");
    profile["meters"] = {
        {"retrieval", meter("retrieval", "retrieval_bytes", "byte", "gb", "0.01", "gb")},
        {"storage", meter("storage", "storage_byte_hours", "byte_hour", "gb_month", "0.0125", "gb_month")},
    };
    profile["storage_rules"] = nlohmann::json::array({{
        {"minimum_billable_object_size_bytes", 131072},
        {"minimum_storage_duration_days", 30}
    }});
    return profile;
}

nlohmann::json minimalEstimate(const std::string& cost = "0.01234567") {
    return {
        {"estimated_cost", cost},
        {"currency", "USD"},
        {"breakdown", nlohmann::json::array({{{"meter_key", "request_write"}, {"cost", cost}}})},
        {"free_tier_applied", nlohmann::json::object()},
        {"rounding_applied", nlohmann::json::object()},
        {"confidence", {{"level", "high"}, {"score", "0.90"}, {"reasons", nlohmann::json::array()}, {"unknowns", nlohmann::json::array()}}},
        {"unknowns", nlohmann::json::array({"taxes"})}
    };
}

nlohmann::json budgetEstimate(const std::string& cost = "0.12345678") {
    auto estimate = minimalEstimate(cost);
    estimate["estimate_mode"] = "budget_conservative";
    estimate["free_tier_policy"] = "ignore_account_wide_free_tiers";
    estimate["free_tiers_applied"] = false;
    return estimate;
}

} // namespace

TEST(S3PricingTest, ResolvesProviderTierAndRegionMappings) {
    using vh::vault::model::S3Provider;
    using vh::storage::s3::pricing::resolvePriceProfileTarget;

    const auto aws = vh::storage::s3::provider::resolve(S3Provider::AWS);
    {
        const auto target = resolvePriceProfileTarget(aws, priceKey(S3Provider::AWS), std::nullopt);
        ASSERT_TRUE(target);
        EXPECT_EQ("aws-s3", target->provider);
        EXPECT_EQ("us-east-1", target->region);
        EXPECT_EQ("standard", target->storage_class);
    }
    {
        const auto tier = aws->normalizeStorageTier("standard_ia");
        ASSERT_TRUE(tier.ok) << tier.error;
        const auto target = resolvePriceProfileTarget(aws, priceKey(S3Provider::AWS), tier.resolved);
        ASSERT_TRUE(target);
        EXPECT_EQ("aws-s3", target->provider);
        EXPECT_EQ("us-east-1", target->region);
        EXPECT_EQ("standard-ia", target->storage_class);
    }

    const auto r2 = vh::storage::s3::provider::resolve(S3Provider::CloudflareR2);
    {
        const auto target = resolvePriceProfileTarget(r2, priceKey(S3Provider::CloudflareR2, "auto"), std::nullopt);
        ASSERT_TRUE(target);
        EXPECT_EQ("cloudflare-r2", target->provider);
        EXPECT_EQ("global", target->region);
        EXPECT_EQ("standard", target->storage_class);
    }
    {
        const auto tier = r2->normalizeStorageTier("infrequent_access");
        ASSERT_TRUE(tier.ok) << tier.error;
        const auto target = resolvePriceProfileTarget(r2, priceKey(S3Provider::CloudflareR2, "auto"), tier.resolved);
        ASSERT_TRUE(target);
        EXPECT_EQ("cloudflare-r2", target->provider);
        EXPECT_EQ("global", target->region);
        EXPECT_EQ("infrequent-access", target->storage_class);
    }

    const auto generic = vh::storage::s3::provider::resolve(S3Provider::Other);
    EXPECT_FALSE(resolvePriceProfileTarget(generic, priceKey(S3Provider::Other), std::nullopt));
}

// The catalog prices STANDARD and STANDARD_IA only. Every other tier is unknown, by name: never zero, never another
// tier's price, never an exception.
TEST(S3PricingTest, AwsTiersWithoutAPriceAreUnknownByName) {
    using namespace vh::storage::s3::pricing;
    using vh::vault::model::S3Provider;
    const auto aws = vh::storage::s3::provider::resolve(S3Provider::AWS);
    auto store = vh::test_support::recovery_pricing::catalogStore();
    vh::sync::model::S3CostEstimate planned;
    planned.put_requests = 1000;
    for (const std::string id : {"onezone_ia", "intelligent_tiering", "glacier_ir", "glacier", "deep_archive"}) {
        SCOPED_TRACE(id);
        const auto tier = aws->normalizeStorageTier(id);
        ASSERT_TRUE(tier.ok) << tier.error;
        EXPECT_FALSE(resolvePriceProfileTarget(aws, priceKey(S3Provider::AWS), tier.resolved));
        const auto report = estimatePlannedS3Sync(
            PriceSubject{.profile = aws, .key = priceKey(S3Provider::AWS), .tier = tier.resolved}, planned, {},
            store.get());
        EXPECT_FALSE(report.available);
        EXPECT_NE(report.unavailable_reason.find("no price for storage tier " + id), std::string::npos)
            << report.unavailable_reason;
        EXPECT_NE(report.unavailable_reason.find("unknown"), std::string::npos);
    }
}

// A vault whose directories write in other tiers: a run that writes is priced at the dearest, and has no price when one
// of them has none (an enforcing budget then refuses it); a run that only reads keeps the vault's own price.
TEST(S3PricingTest, WritesArePricedAtTheDearestTierInUse) {
    using namespace vh::storage::s3::pricing;
    using vh::vault::model::S3Provider;
    const auto aws = vh::storage::s3::provider::resolve(S3Provider::AWS);
    const auto tier = [&](const char* id) { return *aws->normalizeStorageTier(id).resolved; };
    auto store = vh::test_support::recovery_pricing::catalogStore();
    vh::sync::model::S3CostEstimate writes, reads;
    writes.put_requests = 100'000;
    reads.get_requests = 100'000;
    const auto price = [&](const char* own, const std::vector<vh::storage::s3::provider::StorageTier>& others,
                           const vh::sync::model::S3CostEstimate& planned) {
        return estimatePlannedS3Sync(PriceSubject{.profile = aws, .key = priceKey(S3Provider::AWS), .tier = tier(own),
                                                  .write_tiers = others}, planned, {}, store.get());
    };
    const auto standard = price("standard", {}, writes), rare = price("standard_ia", {}, writes);
    ASSERT_TRUE(standard.available && rare.available) << standard.unavailable_reason << rare.unavailable_reason;
    ASSERT_GT(std::stod(rare.estimated_cost), std::stod(standard.estimated_cost));
    EXPECT_EQ(price("standard", {tier("standard_ia")}, writes).estimated_cost, rare.estimated_cost);
    EXPECT_EQ(price("standard_ia", {tier("standard")}, writes).estimated_cost, rare.estimated_cost);
    EXPECT_FALSE(price("standard", {tier("standard_ia"), tier("deep_archive")}, writes).available);
    EXPECT_EQ(price("standard", {tier("deep_archive")}, reads).estimated_cost,
              price("standard", {}, reads).estimated_cost);
}

// Server #547: a B2 vault resolved to no price profile at all, so every estimate said "S3 provider has no price-bot
// profile". B2 runs as a generic S3-compatible profile; the key names the provider, and B2's published rates are one
// global pay-as-you-go profile whatever the bucket's region.
TEST(S3PricingTest, ResolvesBackblazeB2ToTheGlobalStandardProfile) {
    using vh::vault::model::S3Provider;
    using vh::storage::s3::pricing::resolvePriceProfileTarget;

    const auto b2 = vh::storage::s3::provider::resolve(S3Provider::BackblazeB2);
    const auto target = resolvePriceProfileTarget(b2, priceKey(S3Provider::BackblazeB2, "us-west-004"), std::nullopt);
    ASSERT_TRUE(target);
    EXPECT_EQ("backblaze-b2/global/standard", target->profileId());
    EXPECT_FALSE(b2->costProfileId()) << "request budgets keep treating B2 as generic";
    EXPECT_FALSE(resolvePriceProfileTarget(b2, nullptr, std::nullopt)) << "without a key nothing names the provider";

    // Other generic providers still have no catalog mapping.
    const auto wasabi = vh::storage::s3::provider::resolve(S3Provider::Wasabi);
    EXPECT_FALSE(resolvePriceProfileTarget(wasabi, priceKey(S3Provider::Wasabi), std::nullopt));
}

TEST(S3PricingTest, BackblazeB2PlannedSyncIsPricedFromThePublishedArtifacts) {
    using namespace vh::storage::s3::pricing;
    using vh::vault::model::S3Provider;

    auto store = vh::test_support::recovery_pricing::catalogStore();
    vh::sync::model::S3CostEstimate planned;
    planned.put_requests = 1000;
    planned.get_requests = 500;
    planned.planned_body_download_bytes = 5'000'000'000ull;

    const auto report = estimatePlannedS3Sync(
        PriceSubject{
            .profile = vh::storage::s3::provider::resolve(S3Provider::BackblazeB2),
            .key = priceKey(S3Provider::BackblazeB2, "us-west-004"),
            .tier = std::nullopt},
        planned, {}, store.get());

    ASSERT_TRUE(report.supported) << report.unavailable_reason;
    ASSERT_TRUE(report.available) << report.unavailable_reason;
    EXPECT_FALSE(report.stale);
    EXPECT_TRUE(report.catalog_verified);
    EXPECT_EQ("backblaze-b2/global/standard", report.price_profile_id);
    EXPECT_EQ("USD", report.currency);
    // Requests are free Class A/B/C; 5 GB downloaded with no stored bytes in the plan is billable egress at 0.01/GB.
    EXPECT_EQ("0.05000000", report.estimated_cost);
}

namespace {

class StaleCatalogStore final : public vh::storage::s3::pricing::IPriceCatalogStore {
public:
    vh::storage::s3::pricing::PriceCatalogProfileResult getProfile(
        const vh::storage::s3::pricing::PriceProfileTarget&,
        bool) override {
        vh::storage::s3::pricing::PriceCatalogProfileResult result;
        result.ok = true;
        result.stale = true;
        result.stale_reason = "the price catalog expired at 2026-12-12T12:30:00Z";
        result.age_seconds = 3 * 24 * 3600;
        result.source = "disk-cache";
        result.profile = vh::storage::s3::pricing::RatingProfile::parse(r2StandardProfile());
        return result;
    }
};

}

// A figure priced from an expired catalog is never shown as current.
TEST(S3PricingTest, StaleCatalogEstimatesSaySoWhereverTheyAreShown) {
    using namespace vh::storage::s3::pricing;
    using vh::vault::model::S3Provider;

    StaleCatalogStore store;
    vh::sync::model::S3CostEstimate planned;
    planned.put_requests = 2'000'000;
    const auto report = estimatePlannedS3Sync(
        PriceSubject{
            .profile = vh::storage::s3::provider::resolve(S3Provider::CloudflareR2),
            .key = priceKey(S3Provider::CloudflareR2, "auto"),
            .tier = std::nullopt},
        planned, {}, &store);

    ASSERT_TRUE(report.available) << report.unavailable_reason;
    EXPECT_TRUE(report.stale);
    ASSERT_FALSE(report.unknowns.empty());
    EXPECT_EQ(report.unknowns.front(),
              "priced from a stale price catalog: the price catalog expired at 2026-12-12T12:30:00Z (published 72 "
              "hours ago); current provider prices may differ");

    const auto dryRun = formatPriceEstimateForDryRun(report);
    EXPECT_NE(std::string::npos, dryRun.find("(STALE: from an expired price catalog; not current prices)"));

    auto event = std::make_shared<vh::sync::model::Event>();
    event->applyS3PriceEstimate(report);
    const nlohmann::json encoded = event;
    EXPECT_NE(std::string::npos, encoded.at("s3_price_unknowns").at(0).get<std::string>().find("stale"));
}

TEST(S3PricingTest, GatewayEstimateUsesRequestStorageClassOverride) {
    using namespace vh::storage::s3::pricing;

    auto vault = std::make_shared<vh::vault::model::S3Vault>();
    vault->id = 7;
    vault->owner_id = 9;

    vh::storage::CloudEngine engine;
    engine.vault = vault;
    engine.setS3ProviderProfileForTesting(
        vh::storage::s3::provider::resolve(vh::vault::model::S3Provider::CloudflareR2));

    RecordingCatalogStore catalog;
    const auto report = estimateGatewayS3Request(
        engine.onlyRemote(),
        {
            .vault_id = vault->id,
            .provider_key = "cloudflare-r2",
            .provider_supported = true,
            .operation = S3GatewayOperation::GetObject,
            .request_count = 1,
            .upload_bytes = 0,
            .download_bytes = 1024 * 1024,
            .object_count = 1,
            .storage_class = "STANDARD_IA"
        },
        {.mode = PriceEstimateMode::BudgetConservative},
        &catalog);

    ASSERT_EQ(1u, catalog.targets.size());
    EXPECT_EQ("cloudflare-r2", catalog.targets.front().provider);
    EXPECT_EQ("global", catalog.targets.front().region);
    EXPECT_EQ("infrequent-access", catalog.targets.front().storage_class);
    EXPECT_TRUE(report.supported);
    EXPECT_TRUE(report.available);
    EXPECT_EQ("infrequent-access", report.as_price_estimate_report.target.storage_class);
}

TEST(S3PricingTest, ConvertsS3CostEstimateToUsageInput) {
    vh::sync::model::S3CostEstimate estimate;
    estimate.list_requests = 1;
    estimate.head_requests = 2;
    estimate.get_requests = 3;
    estimate.put_requests = 4;
    estimate.copy_requests = 5;
    estimate.delete_requests = 6;
    estimate.planned_body_download_bytes = 700;
    estimate.planned_upload_bytes = 800;
    estimate.remote_index_objects = 9;

    const auto aws = vh::storage::s3::provider::resolve(vh::vault::model::S3Provider::AWS);
    const auto tier = aws->normalizeStorageTier("standard_ia");
    ASSERT_TRUE(tier.ok) << tier.error;

    const auto usage = vh::storage::s3::pricing::toPriceBotUsageInput(estimate, tier.resolved);
    EXPECT_EQ("1", usage.provider_operation_counts.at("ListObjectsV2"));
    EXPECT_EQ("2", usage.provider_operation_counts.at("HeadObject"));
    EXPECT_EQ("3", usage.provider_operation_counts.at("GetObject"));
    EXPECT_EQ("4", usage.provider_operation_counts.at("PutObject"));
    EXPECT_EQ("5", usage.provider_operation_counts.at("CopyObject"));
    EXPECT_EQ("6", usage.provider_operation_counts.at("DeleteObject"));
    EXPECT_EQ("700", usage.downloaded_bytes);
    EXPECT_EQ("800", usage.uploaded_bytes);
    EXPECT_EQ("700", usage.retrieval_bytes);
    EXPECT_EQ("9", usage.object_count);
}

TEST(S3PricingTest, ParsesProfileAndEstimatePreservingDecimalStrings) {
    const auto profile = vh::storage::s3::pricing::RatingProfile::parse(
        minimalProfile("cloudflare-r2", "global", "standard"));
    EXPECT_EQ("cloudflare-r2/global/standard", profile.profile_id);
    EXPECT_EQ("fixture-catalog", profile.catalog_version);
    EXPECT_EQ("high", profile.confidence_level);

    const auto estimate = vh::storage::s3::pricing::EstimateResult::parse(minimalEstimate("12.34000000"));
    EXPECT_EQ("12.34000000", estimate.estimated_cost);
    EXPECT_EQ("USD", estimate.currency);
    EXPECT_EQ("high", estimate.confidence_level);
    EXPECT_TRUE(estimate.estimate_mode.empty());
    EXPECT_TRUE(estimate.free_tier_policy.empty());
    EXPECT_FALSE(estimate.free_tiers_applied.has_value());
    ASSERT_EQ(1u, estimate.unknowns.size());
    EXPECT_EQ("taxes", estimate.unknowns.front());

    const auto budget = vh::storage::s3::pricing::EstimateResult::parse(
        budgetEstimate("13.37000000"));
    EXPECT_EQ("13.37000000", budget.estimated_cost);
    EXPECT_EQ("budget_conservative", budget.estimate_mode);
    EXPECT_EQ("ignore_account_wide_free_tiers", budget.free_tier_policy);
    ASSERT_TRUE(budget.free_tiers_applied.has_value());
    EXPECT_FALSE(*budget.free_tiers_applied);
}

TEST(S3PricingTest, LocalEstimatorMatchesR2StandardReportingAndBudgetConservativeSemantics) {
    using namespace vh::storage::s3::pricing;
    const auto profile = RatingProfile::parse(r2StandardProfile());

    UsageInput usage;
    usage.provider_operation_counts["PutObject"] = "1000";
    usage.provider_operation_counts["GetObject"] = "1000";
    usage.storage_byte_hours["standard"] = "3650000000000"; // 5 GB-months.

    const auto reporting = LocalEstimator{}.estimate(profile, usage, {.mode = PriceEstimateMode::Reporting});
    EXPECT_EQ("0.00000000", reporting.estimated_cost);
    EXPECT_EQ("reporting", reporting.estimate_mode);
    EXPECT_EQ("apply_free_tiers", reporting.free_tier_policy);
    ASSERT_TRUE(reporting.free_tiers_applied.has_value());
    EXPECT_TRUE(*reporting.free_tiers_applied);
    EXPECT_EQ("5", reporting.free_tier_applied.at("storage"));

    const auto conservative = LocalEstimator{}.estimate(
        profile,
        usage,
        {.mode = PriceEstimateMode::BudgetConservative});
    EXPECT_EQ("4.93500000", conservative.estimated_cost);
    EXPECT_EQ("budget_conservative", conservative.estimate_mode);
    EXPECT_EQ("ignore_account_wide_free_tiers", conservative.free_tier_policy);
    ASSERT_TRUE(conservative.free_tiers_applied.has_value());
    EXPECT_FALSE(*conservative.free_tiers_applied);
    EXPECT_TRUE(conservative.free_tier_applied.empty());
    EXPECT_NE(
        std::find(
            conservative.unknowns.begin(),
            conservative.unknowns.end(),
            "account-level free tiers intentionally ignored for budget-safe estimate"),
        conservative.unknowns.end());
}

TEST(S3PricingTest, LocalEstimatorMatchesR2InfrequentAccessRetrievalAndEarlyDelete) {
    using namespace vh::storage::s3::pricing;
    const auto profile = RatingProfile::parse(r2InfrequentAccessProfile());

    UsageInput usage;
    usage.storage_byte_hours["infrequent-access"] = "7300000000000"; // 10 GB-months.
    usage.retrieval_bytes = "100000000000";
    usage.early_delete_gb_days["infrequent-access"] = "30";

    const auto result = LocalEstimator{}.estimate(profile, usage);
    EXPECT_EQ("1.11000000", result.estimated_cost);
    ASSERT_TRUE(result.breakdown.is_array());
    EXPECT_TRUE(std::ranges::any_of(result.breakdown, [](const nlohmann::json& item) {
        return item.value("meter_key", "") == "minimum_duration_penalty";
    }));
}

TEST(S3PricingTest, LocalEstimatorMatchesAwsStandardFixtureSemantics) {
    using namespace vh::storage::s3::pricing;
    const auto profile = RatingProfile::parse(awsStandardProfile());

    UsageInput usage;
    usage.storage_byte_hours["standard"] = "73000000000000"; // 1e11 bytes for a month: 93.1 of S3's GB (2^30 bytes).
    usage.provider_operation_counts["PutObject"] = "1000";
    usage.provider_operation_counts["GetObject"] = "1000";

    const auto result = LocalEstimator{}.estimate(profile, usage);
    EXPECT_EQ("2.14744192", result.estimated_cost);
}

TEST(S3PricingTest, LocalEstimatorAppliesMinimumObjectSizeRetrievalMinimumAndOperationAggregation) {
    using namespace vh::storage::s3::pricing;
    auto profileJson = awsStandardIaProfile();
    profileJson["meters"]["retrieval"]["rules"] = {{"minimum_retrieval_object_size_bytes", 131072}};
    profileJson["meters"]["request_write"] = meter(
        "request_write",
        "request",
        "operation",
        "request_1000",
        "0.01",
        "request_1000");
    profileJson["operation_map"] = {
        {"PutObject", opMap("request_write", "2")},
        {"CopyObject", opMap("request_write")}
    };
    const auto profile = RatingProfile::parse(profileJson);

    UsageInput usage;
    usage.storage_byte_hours["standard-ia"] = "1";
    usage.object_count_hours["standard-ia"] = "730";
    usage.retrieval_bytes = "1";
    usage.retrieval_object_count = "1";
    usage.provider_operation_counts["PutObject"] = "10";
    usage.provider_operation_counts["CopyObject"] = "5";
    usage.early_delete_gb_days["standard-ia"] = "1";

    const auto result = LocalEstimator{}.estimate(profile, usage);
    const auto storage = *std::ranges::find_if(result.breakdown, [](const nlohmann::json& item) {
        return item.value("meter_key", "") == "storage";
    });
    EXPECT_EQ("0.0001220703125", storage.at("billable_quantity"));  // 128 KiB of S3's GB: 2^17 / 2^30
    const auto retrieval = *std::ranges::find_if(result.breakdown, [](const nlohmann::json& item) {
        return item.value("meter_key", "") == "retrieval";
    });
    EXPECT_EQ("0.0001220703125", retrieval.at("billable_quantity"));
    const auto write = *std::ranges::find_if(result.breakdown, [](const nlohmann::json& item) {
        return item.value("meter_key", "") == "request_write";
    });
    EXPECT_EQ("25", write.at("quantity"));
    EXPECT_TRUE(std::ranges::any_of(result.breakdown, [](const nlohmann::json& item) {
        return item.value("meter_key", "") == "minimum_duration_penalty";
    }));
}

TEST(S3PricingTest, EventJsonIncludesPriceEstimateFields) {
    vh::storage::s3::pricing::PriceEstimateReport report;
    report.available = true;
    report.supported = true;
    report.target = {"aws-s3", "us-east-1", "standard"};
    report.estimated_cost = "0.12345678";
    report.currency = "USD";
    report.price_profile_id = "aws-s3/us-east-1/standard";
    report.catalog_version = "20260526T200010Z";
    report.confidence_level = "high";
    report.estimate_mode = "reporting";
    report.free_tier_policy = "apply_free_tiers";
    report.free_tiers_applied = true;
    report.unknowns = {"taxes"};
    report.breakdown = nlohmann::json::array({{{"meter_key", "request_write"}, {"cost", "0.12345678"}}});

    auto event = std::make_shared<vh::sync::model::Event>();
    event->applyS3PriceEstimate(report);

    vh::storage::s3::pricing::PriceEstimateReport budget = report;
    budget.estimated_cost = "1.23000000";
    budget.estimate_mode = "budget_conservative";
    budget.free_tier_policy = "ignore_account_wide_free_tiers";
    budget.free_tiers_applied = false;
    event->applyS3BudgetPriceEstimate(budget);

    nlohmann::json encoded = event;
    EXPECT_EQ("0.12345678", encoded.at("s3_estimated_cost"));
    EXPECT_EQ("USD", encoded.at("s3_estimated_cost_currency"));
    EXPECT_EQ("aws-s3/us-east-1/standard", encoded.at("s3_price_profile_id"));
    EXPECT_EQ("20260526T200010Z", encoded.at("s3_price_catalog_version"));
    EXPECT_EQ("high", encoded.at("s3_price_confidence_level"));
    EXPECT_EQ("reporting", encoded.at("s3_price_estimate_mode"));
    EXPECT_EQ("apply_free_tiers", encoded.at("s3_price_free_tier_policy"));
    EXPECT_TRUE(encoded.at("s3_price_free_tiers_applied"));
    ASSERT_TRUE(encoded.at("s3_price_unknowns").is_array());
    EXPECT_EQ("taxes", encoded.at("s3_price_unknowns").at(0));
    ASSERT_TRUE(encoded.at("s3_price_breakdown").is_array());
    EXPECT_EQ("1.23000000", encoded.at("s3_budget_estimated_cost"));
    EXPECT_EQ("USD", encoded.at("s3_budget_estimated_cost_currency"));
    EXPECT_EQ("budget_conservative", encoded.at("s3_budget_estimate_mode"));
    EXPECT_EQ("ignore_account_wide_free_tiers", encoded.at("s3_budget_free_tier_policy"));
    EXPECT_FALSE(encoded.at("s3_budget_free_tiers_applied"));
}

TEST(S3PricingTest, DryRunFormatShowsEstimateModeAndFreeTierPolicy) {
    vh::storage::s3::pricing::PriceEstimateReport report;
    report.available = true;
    report.supported = true;
    report.target = {"cloudflare-r2", "global", "standard"};
    report.estimated_cost = "0.00000000";
    report.currency = "USD";
    report.price_profile_id = "cloudflare-r2/global/standard";
    report.catalog_version = "fixture";
    report.catalog_source = "disk-cache";
    report.confidence_level = "high";
    report.estimate_mode = "budget_conservative";
    report.free_tier_policy = "ignore_account_wide_free_tiers";
    report.free_tiers_applied = false;

    const auto output = vh::storage::s3::pricing::formatPriceEstimateForDryRun(
        report,
        "Budget-safe estimate");
    EXPECT_NE(std::string::npos, output.find("Budget-safe estimate"));
    EXPECT_NE(std::string::npos, output.find("Mode: budget_conservative"));
    EXPECT_NE(std::string::npos, output.find("Free tier policy: ignore_account_wide_free_tiers"));
    EXPECT_NE(std::string::npos, output.find("Free tiers applied: no"));
    EXPECT_NE(std::string::npos, output.find("Catalog source: disk-cache"));
}

TEST(S3PricingTest, PriceBudgetValidationRejectsUnsafeInputs) {
    using namespace vh::storage::s3::pricing;

    EXPECT_TRUE(isSupportedPriceBudgetProvider("aws-s3"));
    EXPECT_TRUE(isSupportedPriceBudgetProvider("cloudflare-r2"));
    EXPECT_FALSE(isSupportedPriceBudgetProvider("generic-s3-compatible"));

    EXPECT_TRUE(isValidPriceBudgetDecimal("0"));
    EXPECT_TRUE(isValidPriceBudgetDecimal("12.34567890"));
    EXPECT_FALSE(isValidPriceBudgetDecimal("-1"));
    EXPECT_FALSE(isValidPriceBudgetDecimal("1.123456789"));
    EXPECT_FALSE(isValidPriceBudgetDecimal("1e6"));

    EXPECT_EQ("USD", normalizePriceBudgetCurrency("usd"));
    EXPECT_TRUE(isValidPriceBudgetCurrency("USD"));
    EXPECT_FALSE(isValidPriceBudgetCurrency("US"));
}

TEST(S3PricingTest, PriceBudgetGatewayScopeStringConversions) {
    using namespace vh::storage::s3::pricing;

    EXPECT_EQ("gateway_credential", toString(PriceBudgetScope::GatewayCredential));
    EXPECT_EQ("gateway_credential_vault", toString(PriceBudgetScope::GatewayCredentialVault));
    EXPECT_EQ(PriceBudgetScope::GatewayCredential, priceBudgetScopeFromString("gateway_credential"));
    EXPECT_EQ(PriceBudgetScope::GatewayCredentialVault, priceBudgetScopeFromString("gateway_credential_vault"));
    EXPECT_EQ(PriceBudgetScope::GatewayCredential, priceBudgetScopeFromString("gateway-credential"));
    EXPECT_EQ(PriceBudgetScope::GatewayCredentialVault, priceBudgetScopeFromString("gateway-credential-vault"));
}

TEST(S3PricingTest, PriceBudgetGatewayPolicyAndLedgerSerializeForWeb) {
    using namespace vh::storage::s3::pricing;

    PriceBudgetPolicy policy;
    policy.id = 44;
    policy.scope = PriceBudgetScope::GatewayCredentialVault;
    policy.gateway_credential_id = 12;
    policy.vault_id = 34;
    policy.mode = PriceBudgetMode::Enforce;
    policy.currency = "USD";
    policy.max_monthly_cost = "5.00000000";

    const nlohmann::json policyJson = policy;
    EXPECT_EQ("gateway_credential_vault", policyJson.at("scope"));
    EXPECT_EQ(12, policyJson.at("gateway_credential_id"));
    EXPECT_EQ(34, policyJson.at("vault_id"));
    EXPECT_EQ("5.00000000", policyJson.at("max_monthly_cost"));

    PriceBudgetLedgerEntry entry;
    entry.id = 55;
    entry.policy_id = 44;
    entry.run_uuid = "run-1";
    entry.vault_id = 34;
    entry.gateway_credential_id = 12;
    entry.request_uuid = "request-1";
    entry.operation = "PutObject";
    entry.object_key = "archive/report.bin";
    entry.estimated_cost = "0.00001000";
    entry.provider_key = "aws-s3";
    entry.currency = "USD";
    entry.window = PriceBudgetWindow::Monthly;
    entry.reserved_cost = "0.00001000";
    entry.status = "committed";

    const nlohmann::json ledgerJson = entry;
    EXPECT_EQ(12, ledgerJson.at("gateway_credential_id"));
    EXPECT_EQ("request-1", ledgerJson.at("request_uuid"));
    EXPECT_EQ("PutObject", ledgerJson.at("operation"));
    EXPECT_EQ("archive/report.bin", ledgerJson.at("object_key"));
    EXPECT_EQ("0.00001000", ledgerJson.at("estimated_cost"));
    EXPECT_EQ("monthly", ledgerJson.at("window"));
}

TEST(S3PricingTest, PriceBudgetDryRunFormatShowsFailingEnforcementDecision) {
    vh::storage::s3::pricing::PriceBudgetDecision decision;
    decision.allowed = false;
    decision.stalled = true;
    decision.reason = "S3 price budget exceeded for monthly global";
    vh::storage::s3::pricing::PriceBudgetPolicy policy;
    policy.id = 7;
    policy.scope = vh::storage::s3::pricing::PriceBudgetScope::Global;
    policy.mode = vh::storage::s3::pricing::PriceBudgetMode::Enforce;
    policy.currency = "USD";
    policy.max_monthly_cost = "10.00000000";
    decision.policies.push_back(policy);
    decision.checks.push_back({
        .policy_id = 7,
        .scope = vh::storage::s3::pricing::PriceBudgetScope::Global,
        .mode = vh::storage::s3::pricing::PriceBudgetMode::Enforce,
        .window = vh::storage::s3::pricing::PriceBudgetWindow::Monthly,
        .currency = "USD",
        .limit = "10.00000000",
        .used_before = "9.50000000",
        .remaining_before = "0.50000000",
        .requested = "1.00000000",
        .exceeded = true
    });

    const auto output = vh::storage::s3::pricing::formatPriceBudgetDecisionForDryRun(decision);
    EXPECT_NE(std::string::npos, output.find("Applicable policies: 1"));
    EXPECT_NE(std::string::npos, output.find("Result: fail"));
    EXPECT_NE(std::string::npos, output.find("Enforcement would stall: yes"));
    EXPECT_NE(std::string::npos, output.find("remaining before 0.50000000"));
}

TEST(S3PricingTest, PriceBudgetOverrideEligibilityOnlyAllowsLimitExceedance) {
    using namespace vh::storage::s3::pricing;

    PriceBudgetService service;
    PriceBudgetDecision limitDecision;
    limitDecision.stalled = true;
    limitDecision.allowed = false;
    limitDecision.reason = "S3 price budget exceeded for monthly global";
    limitDecision.checks.push_back({
        .policy_id = 12,
        .scope = PriceBudgetScope::Global,
        .mode = PriceBudgetMode::Enforce,
        .window = PriceBudgetWindow::Monthly,
        .currency = "USD",
        .limit = "10.00000000",
        .used_before = "9.50000000",
        .remaining_before = "0.50000000",
        .requested = "1.00000000",
        .exceeded = true
    });

    EXPECT_TRUE(service.isLimitOverrideEligible(limitDecision));
    EXPECT_EQ((std::vector<std::uint32_t>{12}), service.exceededEnforcePolicyIds(limitDecision));

    PriceBudgetDecision catalogDecision = limitDecision;
    catalogDecision.reason = "S3 pricing catalog is unverified";
    EXPECT_FALSE(service.isLimitOverrideEligible(catalogDecision));
    EXPECT_EQ((std::vector<std::uint32_t>{12}), service.exceededEnforcePolicyIds(catalogDecision));
}

TEST(S3PricingTest, PriceBudgetCommandCenterModelsSerializeForWeb) {
    using namespace vh::storage::s3::pricing;

    PriceBudgetNotification notification;
    notification.id = 5;
    notification.type = "budget.sync_blocked";
    notification.severity = "critical";
    notification.title = "S3 price budget blocked sync";
    notification.message = "Projected cost exceeds policy.";
    notification.scope = "vault";
    notification.vault_id = 42;
    notification.provider_key = "aws-s3";
    notification.policy_id = 12;
    notification.run_uuid = "run-1";
    notification.metadata = {{"estimated_cost", "1.00000000"}};
    notification.created_at = "2026-05-29T00:00:00Z";

    nlohmann::json notificationJson = notification;
    EXPECT_EQ("budget.sync_blocked", notificationJson.at("type"));
    EXPECT_EQ("critical", notificationJson.at("severity"));
    EXPECT_EQ(42, notificationJson.at("vault_id"));
    EXPECT_EQ("1.00000000", notificationJson.at("metadata").at("estimated_cost"));

    PriceBudgetOverride budgetOverride;
    budgetOverride.id = 8;
    budgetOverride.vault_id = 42;
    budgetOverride.requested_by = 7;
    budgetOverride.status = "requested";
    budgetOverride.reason = "One-time migration";
    budgetOverride.policy_ids = {12};
    budgetOverride.estimated_cost = "1.00000000";
    budgetOverride.currency = "USD";
    budgetOverride.expires_at = "2026-05-29T00:30:00Z";
    budgetOverride.created_at = "2026-05-29T00:00:00Z";

    nlohmann::json overrideJson = budgetOverride;
    EXPECT_EQ("requested", overrideJson.at("status"));
    EXPECT_EQ(42, overrideJson.at("vault_id"));
    EXPECT_EQ(12, overrideJson.at("policy_ids").at(0));
    EXPECT_EQ("1.00000000", overrideJson.at("estimated_cost"));
}
