#include "storage/s3/pricing/PriceCatalogService.hpp"

#include "config/Registry.hpp"
#include "db/query/peer/Peer.hpp"
#include "log/Registry.hpp"
#include "peer/Links.hpp"
#include "peer/PriceArtifact.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/s3/pricing/PriceBotService.hpp"
#include "storage/s3/pricing/PriceCatalogRefresher.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/pricing/PriceProfileResolver.hpp"

#include <mutex>
#include <set>
#include <utility>

namespace vh::storage::s3::pricing {
namespace {

// The running service, for notifyPricingConfigChanged. The mutex is held across the wake, so the service cannot be
// destroyed between the lookup and the call.
std::mutex gRunningPriceCatalogServiceMutex;
PriceCatalogService* gRunningPriceCatalogService{nullptr};
std::map<std::string, PriceTime> gPriceBundleOffers;
uint64_t gPriceSettingsEpoch{0};
uint64_t gPriceRouteEpoch{0};

void pcsvClearRunning(const PriceCatalogService* service) {
    std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
    if (gRunningPriceCatalogService == service) {
        gRunningPriceCatalogService = nullptr;
        gPriceBundleOffers.clear();
    }
}

} // namespace

std::vector<PriceSubject> nodePriceSubjects() {
    std::vector<PriceSubject> subjects;
    const auto& manager = runtime::Deps::get().storageManager;
    if (!manager) return subjects;
    for (const auto& engine : manager->getEngines()) {
        const auto cloud = std::dynamic_pointer_cast<CloudEngine>(engine);
        if (!cloud) continue;
        for (const auto& remote : cloud->remotes()) {
            if (!remote->providerProfile()) continue;
            auto subject = priceSubjectOf(*remote);
            for (auto& tier : std::exchange(subject.write_tiers, {}))
                subjects.push_back({.profile = subject.profile, .key = subject.key, .tier = std::move(tier)});
            subjects.push_back(std::move(subject));
        }
    }
    return subjects;
}

bool nodeHasPricedUpstream() {
    const auto subjects = nodePriceSubjects();
    return !upstreamPriceTargets(subjects).empty();
}

void notifyPriceRoutesChanged() {
    std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
    ++gPriceRouteEpoch;
    if (gRunningPriceCatalogService) gRunningPriceCatalogService->wakeNow();
}

void wakePriceCatalogService() {
    std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
    if (gRunningPriceCatalogService) gRunningPriceCatalogService->wakeNow();
}

std::map<std::string, PriceTime> priceBundleOffers() {
    std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
    return gPriceBundleOffers;
}

void notifyPricingConfigChanged() {
    {
        std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
        ++gPriceSettingsEpoch;
        gPriceBundleOffers.clear();
        if (gRunningPriceCatalogService) gRunningPriceCatalogService->wakeNow();
    }
    wakePriceBotService();
}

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

PriceCatalogService::~PriceCatalogService() {
    pcsvClearRunning(this);
    stop();
}

void PriceCatalogService::wakeNow() { wake(); }

void PriceCatalogService::wake() {
    {
        std::scoped_lock lock(wakeMutex_);
        woken_ = true;
    }
    wakeCv_.notify_all();
}

void PriceCatalogService::onStop() { wake(); }

void PriceCatalogService::runLoop() {
    {
        std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
        gRunningPriceCatalogService = this;
    }
    // Give a previously linked server one brief chance to restore its sessions before an HTTP fallback.
    const auto startup = std::chrono::steady_clock::now();
    uint64_t routes = 0;
    PriceCatalogRefresher refresher;
    std::shared_ptr<PriceCatalogStore> store;
    while (!shouldStop()) {
        uint64_t epoch;
        {
            std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
            epoch = gPriceSettingsEpoch;
            if (routes != gPriceRouteEpoch) {
                routes = gPriceRouteEpoch;
                refresher.routesChanged();
            }
        }
        // Rebuilt when config.pricing changes (policy, switch, source): the change applies at the next pass.
        if (const auto current = sharedPriceCatalog(); current != store) {
            if (store) store->setWakeHook({});
            store = current;
            store->setWakeHook([this] { wake(); });
            refresher = PriceCatalogRefresher{};  // a new policy or source starts without the old one's backoff
        }

        std::map<std::string, PriceTime> offers;
        PriceCatalogRefresher::Tick tick;
        try {
            const auto subjects = nodePriceSubjects();
            const auto targets = upstreamPriceTargets(subjects);
            const auto cancelled = [&] { return shouldStop() || store != sharedPriceCatalog(); };
            const auto remaining = startup + peer::kPingTimeout - std::chrono::steady_clock::now();
            const auto now = std::chrono::system_clock::now();
            const bool discovering = remaining > std::chrono::steady_clock::duration::zero() && !targets.empty() &&
                                     config::Registry::servicePolicy().discovery.accept_max_hops &&
                                     config::Registry::servicePolicy().discovery.price_max_hops &&
                                     db::query::peer::Peers::anyRecorded();
            tick = refresher.tick(*store, !targets.empty(), now, [&]() -> std::optional<bool> {
                const auto links = peer::linkService();
                if (!links) return std::nullopt;
                return links->acquirePrices({*store, targets, cancelled});
            }, [&] { return !discovering && !cancelled(); });
            if (discovering) tick.next = std::min(tick.next, now + std::chrono::ceil<std::chrono::seconds>(remaining));
            offers = store->availableBundles();
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[PriceCatalogService] Refresh pass failed: {}", e.what());
            tick.next = std::chrono::system_clock::now() + refresher.policy().first_backoff;
        }
        {
            std::scoped_lock lock(gRunningPriceCatalogServiceMutex);
            if (epoch == gPriceSettingsEpoch && gRunningPriceCatalogService == this)
                gPriceBundleOffers = std::move(offers);
        }
        if (tick.fetched) {
            if (tick.ok) log::Registry::storage()->info("[PriceCatalogService] Price catalog fetched ({} requests); "
                                                        "active catalog {}", tick.requests, store->activeGeneratedAt());
            else log::Registry::storage()->warn("[PriceCatalogService] Price catalog fetch failed ({} requests): {}",
                                                tick.requests, tick.error);
        }

        std::unique_lock lock(wakeMutex_);
        wakeCv_.wait_until(lock, tick.next, [this] { return woken_ || shouldStop(); });
        woken_ = false;
    }
    if (store) store->setWakeHook({});
    pcsvClearRunning(this);
}

} // namespace vh::storage::s3::pricing
