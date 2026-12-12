#pragma once

#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include <chrono>
#include <optional>
#include <string>

namespace vh::storage::s3::pricing {

// When the catalog is fetched (#547). The hosted bot republishes every 24 h and each catalog is valid for 72 h.
struct PriceRefreshPolicy {
    std::chrono::seconds interval{std::chrono::hours(24)};       // refetch once the catalog is this old
    std::chrono::seconds expiry_margin{std::chrono::hours(12)};  // ... or this close to its expiry
    std::chrono::seconds first_backoff{std::chrono::minutes(5)};  // after a failed or fruitless fetch, doubling
    std::chrono::seconds max_backoff{std::chrono::hours(6)};
    std::chrono::seconds idle_poll{std::chrono::minutes(15)};    // upstreams are looked at again at least this often
};

// The refresh decisions, kept free of threads and sleeps: PriceCatalogService calls tick() and sleeps until the time
// it returns (or until a lookup wakes it); tests drive it with an injected clock and a fake transport.
class PriceCatalogRefresher final {
public:
    explicit PriceCatalogRefresher(PriceRefreshPolicy policy = {});

    struct Tick {
        bool fetched{false};  // a refresh was attempted
        bool ok{false};
        std::string error;
        std::size_t requests{0};
        PriceTime next;  // look again no later than this
    };

    // One decision at `now`. `needed`: this node has an S3 upstream. Nothing at all while the store says no acquisition
    // may be made (administratively disabled, undecided, no upstream, the source not authorized, no key); otherwise a
    // fetch when due (or asked for), never while backing off after a failure. A failed fetch keeps the cached catalog
    // and retries after a capped, doubling backoff; so does a fetch that brought nothing newer (the source has not
    // republished yet).
    // The linked-server path has its own authorization (including independent keys under Full Sovereignty).
    // nullopt means no eligible route, false means all attempted routes failed.
    using PeerFetch = std::function<std::optional<bool>()>;
    [[nodiscard]] Tick tick(PriceCatalogStore& store, bool needed, PriceTime now, const PeerFetch& peers = {},
                            const std::function<bool()>& mayFallback = {});

    // A replacement link needs its own verified read for standby. Keep the retry floor during churn.
    void routesChanged() {
        if (peerCurrent_) peerRetryAt_ = lastPeerRead_ + policy_.first_backoff;
    }

    [[nodiscard]] const PriceRefreshPolicy& policy() const noexcept { return policy_; }

private:
    PriceRefreshPolicy policy_;
    PriceTime lastPeerRead_{};
    bool peerCurrent_{false};
    std::optional<PriceTime> peerRetryAt_;
    std::optional<PriceTime> retryAt_;
    std::chrono::seconds backoff_;
};

} // namespace vh::storage::s3::pricing
