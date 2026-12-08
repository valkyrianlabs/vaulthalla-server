#pragma once

#include "concurrency/AsyncService.hpp"
#include "storage/s3/pricing/PriceBotModels.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"

#include <condition_variable>
#include <mutex>
#include <span>
#include <vector>

namespace vh::storage::s3::pricing {

// The price catalog targets of these upstreams: one per provider/region/storage class that has a catalog profile.
// Empty for a node with no S3 upstream, which then never contacts the price source.
[[nodiscard]] std::vector<PriceProfileTarget> upstreamPriceTargets(std::span<const PriceSubject> subjects);

// Keeps the shared price catalog current on a thread of its own (PriceCatalogRefresher decides when), so no FUSE
// request, database connection or request thread ever waits on the network for prices. Wakes early when a lookup
// asks for a profile the catalog lacks or for a refresh.
class PriceCatalogService final : public concurrency::AsyncService {
public:
    PriceCatalogService();
    ~PriceCatalogService() override;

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
