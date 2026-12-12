#include "storage/s3/pricing/PriceCatalogRefresher.hpp"

#include "storage/s3/pricing/PriceSourcePolicy.hpp"

#include <algorithm>

namespace vh::storage::s3::pricing {

PriceCatalogRefresher::PriceCatalogRefresher(const PriceRefreshPolicy policy)
    : policy_(policy), backoff_(policy.first_backoff) {}

PriceCatalogRefresher::Tick PriceCatalogRefresher::tick(PriceCatalogStore& store, const bool needed, const PriceTime now,
                                                       const PeerFetch& peers, const std::function<bool()>& mayFallback) {
    Tick out;
    out.next = now + policy_.idle_poll;

    const bool forced = store.takeRefreshRequest();
    if (!needed || pricingPolicyBlocker(store.config())) return out;
    if (peers && (forced || !peerRetryAt_ || now >= *peerRetryAt_)) {
        peerCurrent_ = false;
        if (const auto received = peers()) {
            peerRetryAt_ = now + policy_.first_backoff;
            if (*received) {
                // The signed deadline, never the advertisement's lifetime, controls the next renewal.
                const auto due = store.refreshDueAt(policy_.interval, policy_.expiry_margin);
                peerRetryAt_ = std::max(*peerRetryAt_, due);
                retryAt_.reset();
                backoff_ = policy_.first_backoff;
                lastPeerRead_ = now;
                peerCurrent_ = out.fetched = out.ok = true;
                out.next = std::min(out.next, *peerRetryAt_);
                return out;
            }
        }
    }
    if (peerRetryAt_ && now < *peerRetryAt_) {
        out.next = std::min(out.next, *peerRetryAt_);
        if (peerCurrent_) return out;
    }
    if ((mayFallback && !mayFallback()) || store.acquisitionBlocked(needed)) return out;

    if (!forced) {
        if (retryAt_ && now < *retryAt_) {
            out.next = std::min(out.next, *retryAt_);
            return out;
        }
        const auto due = store.refreshDueAt(policy_.interval, policy_.expiry_margin);
        if (now < due) {
            out.next = std::min(out.next, due);
            return out;
        }
    }

    const auto result = store.refresh(needed);
    out.fetched = true;
    out.ok = result.ok;
    out.error = result.error;
    out.requests = result.requests;

    // Fetched, and nothing is due any more: back on the normal schedule. Failed, or still due (the source has not
    // republished yet): back off.
    if (result.ok) {
        if (const auto due = store.refreshDueAt(policy_.interval, policy_.expiry_margin); due > now) {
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
