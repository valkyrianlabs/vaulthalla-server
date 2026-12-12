#pragma once

#include "concurrency/AsyncService.hpp"
#include "storage/s3/pricing/PriceBotModels.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"

#include <condition_variable>
#include <map>
#include <mutex>
#include <span>
#include <vector>

namespace vh::storage::s3::pricing {

// The price catalog targets of these upstreams: one per provider/region/storage class that has a catalog profile.
// Empty for a node with no S3 upstream, which then never contacts a price source. Only whether it is empty decides
// anything: the request is the same bundle for every node.
[[nodiscard]] std::vector<PriceProfileTarget> upstreamPriceTargets(std::span<const PriceSubject> subjects);

// The running daemon's S3 upstreams (cloud engines with a provider profile). Empty outside the daemon.
[[nodiscard]] std::vector<PriceSubject> nodePriceSubjects();
// Whether this node has an S3 upstream that pricing covers (the acquisition need, the health finding).
[[nodiscard]] bool nodeHasPricedUpstream();

// After pricing settings change (ops::config): wakes the running catalog service and the price bot supervisor
// (PriceBotService) so a new policy applies at once.
void notifyPricingConfigChanged();
// Wakes only the running catalog service (the price bot supervisor, when its state as a price source changed).
void wakePriceCatalogService();
void notifyPriceRoutesChanged();

// Publisher ids and earliest signed expirations from the worker's last check. Never performs I/O.
[[nodiscard]] std::map<std::string, std::chrono::system_clock::time_point> priceBundleOffers();

// Keeps the shared price catalog current on a thread of its own (PriceCatalogRefresher decides when), so no FUSE
// request, database connection or request thread ever waits on the network for prices. Idle (no request, no
// acquisition) while pricing is administratively disabled, the source policy is undecided or nothing needs prices.
// Wakes early when a lookup asks for a refresh or the pricing settings change.
class PriceCatalogService final : public concurrency::AsyncService {
public:
    PriceCatalogService();
    ~PriceCatalogService() override;

    void wakeNow();

protected:
    void runLoop() override;
    void onStop() override;

private:
    void wake();

    std::mutex wakeMutex_;
    std::condition_variable wakeCv_;
    bool woken_{false};
};

} // namespace vh::storage::s3::pricing
