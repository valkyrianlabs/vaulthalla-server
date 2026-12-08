#pragma once

#include "concurrency/AsyncService.hpp"
#include "storage/s3/pricing/PriceBotHost.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"

#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>

namespace vh::storage::s3::pricing {

// The node's own price source under the runtime Manager (#547 change 4): runs PriceBotSupervisor every 2 s (sooner
// when the pricing settings change) with the real process host, so `vaulthalla-price-bot run` is a supervised child of
// the server while pricing is enabled, a source policy is chosen and an S3 upstream needs prices, and stopped
// otherwise. Each release the child publishes is read, verified under the node publisher key exactly as a fetched
// bundle is, and stored as an `independent` catalog (PriceCatalogStore::acceptOwnCatalog). On stop: SIGTERM, up to
// 10 s, then SIGKILL. Publishes its status for `vh pricing status`, ws pricing.status and the health findings.
class PriceBotService final : public concurrency::AsyncService {
public:
    PriceBotService();
    ~PriceBotService() override;

    void wakeNow();

protected:
    void runLoop() override;
    void onStop() override;

private:
    void wake();
    void syncTrust();
    void shutdownChild();

    std::mutex wakeMutex_;
    std::condition_variable wakeCv_;
    bool woken_{false};
    // Kept across restarts of the loop, so a child started before a restart is still tracked and reaped.
    std::unique_ptr<PriceBotProcessHost> host_;
    std::unique_ptr<PriceBotSupervisor> supervisor_;
    std::string trustedKeyId_;
};

// The running daemon's need for its own price source (config.pricing and its S3 upstreams).
[[nodiscard]] PriceBotNeed nodePriceBotNeed();

// After pricing settings change: wakes the running service (notifyPricingConfigChanged calls it).
void wakePriceBotService();

} // namespace vh::storage::s3::pricing
