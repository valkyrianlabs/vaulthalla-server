#include "ops/FsLocalCost.hpp"

#include "storage/Remote.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/model/Action.hpp"

#include <fmt/format.h>

#include <cstdlib>
#include <utility>

namespace vh::ops::fs::local::cost {

std::vector<Reading::Part> Reading::parts() {
    namespace pricing = storage::s3::pricing;
    std::vector<Part> out;
    for (const auto& [remote, count] : parts_) {
        sync::model::S3CostEstimate planned;
        planned.get_requests = count.files;
        planned.planned_body_download_bytes = count.bytes;
        const auto price = pricing::estimatePlannedS3Sync(*remote, planned, {.mode = pricing::PriceEstimateMode::BudgetConservative});
        auto& part = out.emplace_back(Part{.bucket = remote->row().name, .count = count});
        if (price.available) {
            currency = price.currency;
            part.cost = price.estimated_cost;
        } else if (!unpriced) {
            unpriced = price.unavailable_reason;
        }
    }
    return out;
}

std::optional<std::string> Reading::total() {
    double sum = 0;
    for (const auto& part : parts()) {
        if (!part.cost) return std::nullopt;
        sum += std::strtod(part.cost->c_str(), nullptr);
    }
    return parts_.empty() ? std::nullopt : std::make_optional(fmt::format("{:.2f}", sum));
}

void ArchivedConditions::of(const storage::CloudEngine::Copy& copy) {
    const auto profile = copy.remote->providerProfile();
    for (const auto& tier : profile ? profile->storageTiers() : std::vector<storage::s3::provider::StorageTier>{})
        if (tier.wire_class == copy.archive.storage_class) of(tier);
}

void ArchivedConditions::of(const storage::s3::provider::StorageTier& tier) {
    if (!seen_.insert(tier.id).second) return;
    for (const auto& line : storage::s3::provider::tierConditions(tier)) lines.push_back(line);
}

std::vector<storage::s3::provider::StorageTier> archiveTiersAt(const storage::CloudEngine& engine,
                                                              const std::filesystem::path& place) {
    std::vector<storage::s3::provider::StorageTier> tiers;
    for (const auto& remote : engine.remotes())
        if (const auto tier = remote->contentTierFor(place); tier && !tier->immediate_read) tiers.push_back(*tier);
    if (tiers.size() < engine.remotes().size()) tiers.clear();
    return tiers;
}

}
