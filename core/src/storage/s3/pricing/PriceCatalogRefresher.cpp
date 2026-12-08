#include "storage/s3/pricing/PriceCatalogRefresher.hpp"

#include <algorithm>

namespace vh::storage::s3::pricing {

PriceCatalogRefresher::PriceCatalogRefresher(const PriceRefreshPolicy policy)
    : policy_(policy), backoff_(policy.first_backoff) {}

PriceCatalogRefresher::Tick PriceCatalogRefresher::tick(PriceCatalogStore& store,
                                                       const std::vector<PriceProfileTarget>& upstreamTargets,
                                                       const PriceTime now) {
    Tick out;
    out.next = now + policy_.idle_poll;

    auto targets = upstreamTargets;
    for (auto& t : store.wantedTargets()) targets.push_back(std::move(t));
    const bool forced = store.takeRefreshRequest();
    if (!store.config().fetch_enabled || targets.empty()) return out;

    if (!forced) {
        if (retryAt_ && now < *retryAt_) {
            out.next = std::min(out.next, *retryAt_);
            return out;
        }
        const auto due = store.refreshDueAt(targets, policy_.interval, policy_.expiry_margin);
        if (now < due) {
            out.next = std::min(out.next, due);
            return out;
        }
    }

    const auto result = store.refresh(targets);
    out.fetched = true;
    out.ok = result.ok;
    out.error = result.error;
    out.requests = result.requests;

    // Fetched, and nothing is due any more: back on the normal schedule. Failed, or still due (the source has not
    // republished yet, or an artifact the manifest lists is missing): back off.
    if (result.ok) {
        if (const auto due = store.refreshDueAt(targets, policy_.interval, policy_.expiry_margin); due > now) {
            retryAt_.reset();
            backoff_ = policy_.first_backoff;
            out.next = std::min(out.next, due);
            return out;
        }
    }
    retryAt_ = now + backoff_;
    out.next = std::min(out.next, *retryAt_);
    backoff_ = std::min(backoff_ * 2, policy_.max_backoff);
    return out;
}

} // namespace vh::storage::s3::pricing
