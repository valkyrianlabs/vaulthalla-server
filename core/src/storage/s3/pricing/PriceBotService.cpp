#include "storage/s3/pricing/PriceBotService.hpp"

#include "config/Registry.hpp"
#include "log/Registry.hpp"
#include "peer/Links.hpp"
#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include <paths.h>

#include <algorithm>
#include <set>
#include <thread>

namespace vh::storage::s3::pricing {

// Named, not anonymous: the unity build joins this file with the rest of pricing.
namespace price_bot_service_detail {

// The running service, for wakePriceBotService. The mutex is held across the wake.
std::mutex gRunningMutex;
PriceBotService* gRunning{nullptr};

void clearRunning(const PriceBotService* service) {
    std::scoped_lock lock(gRunningMutex);
    if (gRunning == service) gRunning = nullptr;
}

constexpr auto kShutdownPoll = std::chrono::milliseconds(50);
constexpr auto kShutdownLimit = std::chrono::seconds(12);  // the 10 s grace, the SIGKILL and its reap

#if defined(__APPLE__)
constexpr bool kSupported = false;
#else
constexpr bool kSupported = true;
#endif

void logTransition(const ManagedPriceBotStatus& before, const ManagedPriceBotStatus& after) {
    if (before.state == after.state && before.reason == after.reason && before.upgrade_refused == after.upgrade_refused &&
        before.pid == after.pid)
        return;
    const auto& log = log::Registry::storage();
    const auto detail = after.reason.empty() ? std::string{} : ": " + after.reason;
    if (after.state == "refused" || after.state == "backing_off")
        log->warn("[PriceBot] {}{}", after.state, detail);
    else if (after.state == "starting" && after.pid)
        log->info("[PriceBot] started {} (pid {}, version {}, providers {})", after.executable, *after.pid,
                  after.version.empty() ? std::string("unknown") : after.version, after.providers.size());
    else
        log->info("[PriceBot] {}{}", after.state, detail);
    if (!after.upgrade_refused.empty() && after.upgrade_refused != before.upgrade_refused)
        log->warn("[PriceBot] {}", after.upgrade_refused);
}

} // namespace price_bot_service_detail

PriceBotNeed nodePriceBotNeed() {
    const auto pricing = config::Registry::servicePolicy().pricing;
    PriceBotNeed need;
    need.enabled = pricing.enabled;
    need.decided = pricing.source_policy != config::PricingSourcePolicy::Undecided;
    const auto subjects = nodePriceSubjects();
    std::set<std::string> providers;
    const auto targets = upstreamPriceTargets(subjects);
    for (const auto& target : targets) providers.insert(target.provider);
    need.upstream = !providers.empty();
    need.providers.assign(providers.begin(), providers.end());
    if (need.wanted() && price_bot_service_detail::kSupported && !paths::testMode) {
        const auto links = peer::linkService();
        const auto store = sharedPriceCatalog();
        if (links) {
            for (const auto& publisher : links->preferredScrapers(store->ownKeyId())) {
                if (!store->coversStandby(publisher, targets)) continue;
                need.standby = true;
                break;
            }
        }
    }
    return need;
}

void wakePriceBotService() {
    std::scoped_lock lock(price_bot_service_detail::gRunningMutex);
    if (price_bot_service_detail::gRunning) price_bot_service_detail::gRunning->wakeNow();
}

PriceBotService::PriceBotService() : AsyncService("PriceBotSupervisor") {}

PriceBotService::~PriceBotService() {
    price_bot_service_detail::clearRunning(this);
    stop();
}

void PriceBotService::wakeNow() { wake(); }

void PriceBotService::wake() {
    {
        std::scoped_lock lock(wakeMutex_);
        woken_ = true;
    }
    wakeCv_.notify_all();
}

void PriceBotService::onStop() { wake(); }

// The catalog store trusts the node publisher key once it is loaded (it is rebuilt when the key changes).
void PriceBotService::syncTrust() {
    const auto key = host_->loadedKey();
    if (!key || key->keyId() == trustedKeyId_) return;
    setNodePublisherTrust(key->trust());
    trustedKeyId_ = key->keyId();
    log::Registry::storage()->info("[PriceBot] This node's price catalog publisher key: {}", trustedKeyId_);
}

void PriceBotService::shutdownChild() {
    namespace d = price_bot_service_detail;
    if (!supervisor_ || supervisor_->finished()) return;
    const auto need = nodePriceBotNeed();
    supervisor_->beginShutdown(std::chrono::system_clock::now());
    const auto until = std::chrono::steady_clock::now() + d::kShutdownLimit;
    while (!supervisor_->finished() && std::chrono::steady_clock::now() < until) {
        (void)supervisor_->tick(need, std::chrono::system_clock::now());
        if (!supervisor_->finished()) std::this_thread::sleep_for(d::kShutdownPoll);
    }
    if (!supervisor_->finished())
        log::Registry::storage()->warn("[PriceBot] The price bot did not exit after SIGKILL; it dies with the server");
    publishManagedPriceBotStatus(supervisor_->status());
}

void PriceBotService::runLoop() {
    namespace d = price_bot_service_detail;
    {
        std::scoped_lock lock(d::gRunningMutex);
        d::gRunning = this;
    }
    if (!host_) {
        host_ = std::make_unique<PriceBotProcessHost>();
        PriceBotSupervisorPolicy policy;
        policy.state_dir = host_->stateDir();
        policy.public_dir = host_->publicDir();
        // Test instances never run it: a harness or unit-test daemon must not start an installed price bot, which
        // would fetch provider pages. PriceBotSupervisor is tested with a fake host, the process host by an opt-in test.
        const bool supported = d::kSupported && !paths::testMode;
        supervisor_ = std::make_unique<PriceBotSupervisor>(*host_, policy, supported);
        // An existing key is loaded now (never created here), so the node's cached catalogs verify whether or not the
        // price bot runs. One that cannot be read is reported when the price bot is next needed.
        if (supported) {
            try {
                if (auto key = loadNodePublisherKey(false)) host_->adoptKey(std::move(key));
            } catch (const std::exception& e) {
                log::Registry::storage()->warn("[PriceBot] This node's price catalog publisher key cannot be read: {}",
                                               e.what());
            }
        }
    }

    while (!shouldStop()) {
        auto next = std::chrono::system_clock::now() + supervisor_->policy().poll;
        try {
            const auto before = supervisor_->status();
            const auto tick = supervisor_->tick(nodePriceBotNeed(), std::chrono::system_clock::now());
            next = tick.next;
            syncTrust();
            if (tick.publish) {
                std::string error;
                if (const auto bundle = host_->readPublishedBundle(*tick.publish, error)) {
                    const auto result = sharedPriceCatalog()->acceptOwnCatalog(*bundle);
                    if (result.ok) {
                        error.clear();
                        if (result.changed)
                            log::Registry::storage()->info("[PriceBot] Stored this node's own price catalog {} "
                                                           "(generated {})", *tick.publish,
                                                           result.catalog.generated_at);
                    } else {
                        error = result.error;
                    }
                }
                if (!error.empty())
                    log::Registry::storage()->warn("[PriceBot] Refused the published release {}: {}", *tick.publish,
                                                   error);
                supervisor_->consumed(*tick.publish, error);
            }
            const auto& after = supervisor_->status();
            d::logTransition(before, after);
            publishManagedPriceBotStatus(after);
            // Sovereignty with Cloud Fallback fetches the hosted catalog only while this source is failing.
            if (managedPriceBotFailing(before) != managedPriceBotFailing(after) || tick.publish)
                wakePriceCatalogService();
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[PriceBot] Supervision pass failed: {}", e.what());
        }

        std::unique_lock lock(wakeMutex_);
        wakeCv_.wait_until(lock, next, [this] { return woken_ || shouldStop(); });
        woken_ = false;
    }

    shutdownChild();
    d::clearRunning(this);
}

} // namespace vh::storage::s3::pricing
