#include "storage/s3/pricing/PriceCatalogService.hpp"

#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/pricing/PriceCatalogRefresher.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceProfileResolver.hpp"

#include <set>

namespace vh::storage::s3::pricing {
namespace {

std::vector<PriceSubject> priceServiceUpstreams() {
    std::vector<PriceSubject> subjects;
    const auto& manager = runtime::Deps::get().storageManager;
    if (!manager) return subjects;
    for (const auto& engine : manager->getEngines()) {
        const auto cloud = std::dynamic_pointer_cast<CloudEngine>(engine);
        if (!cloud || !cloud->s3ProviderProfile()) continue;
        subjects.push_back({.profile = cloud->s3ProviderProfile(), .key = cloud->s3ApiKey(), .tier = cloud->resolvedStorageTier()});
    }
    return subjects;
}

} // namespace

std::vector<PriceProfileTarget> upstreamPriceTargets(const std::span<const PriceSubject> subjects) {
    std::vector<PriceProfileTarget> targets;
    std::set<std::string> seen;
    for (const auto& subject : subjects) {
        const auto target = resolvePriceProfileTarget(subject.profile, subject.key, subject.tier);
        if (target && seen.insert(target->profileId()).second) targets.push_back(*target);
    }
    return targets;
}

PriceCatalogService::PriceCatalogService() : AsyncService("PriceCatalogService") {}

PriceCatalogService::~PriceCatalogService() { stop(); }

void PriceCatalogService::wake() {
    {
        std::scoped_lock lock(wakeMutex_);
        woken_ = true;
    }
    wakeCv_.notify_all();
}

void PriceCatalogService::onStop() { wake(); }

void PriceCatalogService::runLoop() {
    PriceCatalogRefresher refresher;
    std::shared_ptr<PriceCatalogStore> store;
    while (!shouldStop()) {
        // Rebuilt when pricing.storage_rates_api changes; the off switch (fetch_enabled) applies at once.
        if (const auto current = sharedPriceCatalog(); current != store) {
            if (store) store->setWakeHook({});
            store = current;
            store->setWakeHook([this] { wake(); });
        }

        PriceCatalogRefresher::Tick tick;
        try {
            const auto subjects = priceServiceUpstreams();
            tick = refresher.tick(*store, upstreamPriceTargets(subjects), std::chrono::system_clock::now());
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[PriceCatalogService] Refresh pass failed: {}", e.what());
            tick.next = std::chrono::system_clock::now() + refresher.policy().first_backoff;
        }
        if (tick.fetched) {
            if (tick.ok) log::Registry::storage()->info("[PriceCatalogService] Price catalog {} fetched ({} requests)",
                                                        store->catalogGeneratedAt(), tick.requests);
            else log::Registry::storage()->warn("[PriceCatalogService] Price catalog fetch failed ({} requests): {}",
                                                tick.requests, tick.error);
        }

        std::unique_lock lock(wakeMutex_);
        wakeCv_.wait_until(lock, tick.next, [this] { return woken_ || shouldStop(); });
        woken_ = false;
    }
    if (store) store->setWakeHook({});
}

} // namespace vh::storage::s3::pricing
