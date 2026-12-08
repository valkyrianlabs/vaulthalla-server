#pragma once

#include "config/Config.hpp"
#include "storage/s3/pricing/PriceCatalog.hpp"
#include "storage/s3/pricing/PriceCatalogTransport.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace vh::storage::s3::pricing {

using PriceTime = std::chrono::system_clock::time_point;
using PriceClock = std::function<PriceTime()>;

struct PriceCatalogProfileResult {
    bool ok{false};
    // Past the catalog's expires_at (or stating none): the figures are still given, never as current prices.
    bool stale{false};
    std::string stale_reason;  // "the price catalog expired at …"
    bool signature_verified{false};
    std::optional<std::int64_t> age_seconds;  // since the catalog was published
    std::string source;
    std::string error;
    // Plain notes that travel with the figures, e.g. a provider whose latest price check failed.
    std::vector<std::string> notes;
    RatingProfile profile;
};

class IPriceCatalogStore {
public:
    virtual ~IPriceCatalogStore() = default;

    // Never touches the network. refreshSoon asks the background refresher for a fetch now (the lookup still answers
    // from what is cached).
    [[nodiscard]] virtual PriceCatalogProfileResult getProfile(
        const PriceProfileTarget& target,
        bool refreshSoon = false) = 0;
};

struct PriceCatalogStoreDeps {
    std::shared_ptr<HttpTransport> transport;  // null: nothing can be fetched
    std::filesystem::path cache_root;
    PriceClock clock;                          // null: the system clock
    PriceCatalogTrust trust;
};

// The node's price catalog (#547): verified artifacts in memory, mirrored on disk under the cache root and loaded
// from there once (verified again). Lookups answer from memory only; PriceCatalogService fetches in the background,
// the manifest plus the profiles of this node's upstreams' providers, nothing else. Nothing that fails verification
// under the trusted keys is used, from the network or from the disk cache.
class PriceCatalogStore final : public IPriceCatalogStore {
public:
    // Production: libcurl, <backing path>/price-cache/artifacts, the system clock, priceCatalogTrustFor(config).
    explicit PriceCatalogStore(config::StorageRatesApiConfig config);
    PriceCatalogStore(config::StorageRatesApiConfig config, PriceCatalogStoreDeps deps);

    [[nodiscard]] PriceCatalogProfileResult getProfile(
        const PriceProfileTarget& target,
        bool refreshSoon = false) override;

    // Network (the background refresher only): the manifest, then each profile of `targets` (and of what lookups
    // asked for) that the manifest lists, every artifact verified and hashed against the manifest, from the primary
    // source and then the fallbacks. All or nothing: the catalog and its disk cache change only to a fully verified
    // catalog. Makes no request when fetching is off or no key is trusted.
    [[nodiscard]] PriceCatalogRefreshResult refresh(const std::vector<PriceProfileTarget>& targets);

    // When `targets` next need a fetch: PriceTime::min() (already due) when one the catalog could provide is missing,
    // or there is no catalog;
    // otherwise when the catalog turns `interval` old, or comes within `expiryMargin` of a needed profile's expiry.
    [[nodiscard]] PriceTime refreshDueAt(const std::vector<PriceProfileTarget>& targets,
                                         std::chrono::seconds interval,
                                         std::chrono::seconds expiryMargin);

    // Targets lookups found missing (a vault being configured, a remote attach), fetched with the next refresh.
    [[nodiscard]] std::vector<PriceProfileTarget> wantedTargets() const;
    // Whether a lookup asked for a refresh since the last call.
    [[nodiscard]] bool takeRefreshRequest();
    // Called, without blocking, when a lookup wants a fetch: wakes the background refresher.
    void setWakeHook(std::function<void()> hook);

    [[nodiscard]] const config::StorageRatesApiConfig& config() const noexcept { return config_; }
    [[nodiscard]] std::string catalogGeneratedAt();
    [[nodiscard]] PriceTime now() const;

private:
    struct ArtifactSource {
        std::string base_url;
        std::string label;
    };

    struct Artifact {
        std::string path;
        std::string payload;
        std::string signature;
    };

    struct SourceResult {
        PriceCatalogRefreshResult result;
        std::vector<Artifact> artifacts;  // what to cache, manifest last
    };

    config::StorageRatesApiConfig config_;
    std::shared_ptr<HttpTransport> transport_;
    std::filesystem::path cacheRoot_;
    PriceClock clock_;
    PriceCatalogTrust trust_;

    mutable std::mutex mutex_;
    PriceCatalog catalog_;
    bool hydrated_{false};
    std::map<std::string, PriceProfileTarget> wanted_;
    bool refreshRequested_{false};
    std::string lastError_;
    std::function<void()> wake_;

    void hydrateLocked();
    [[nodiscard]] std::string missingReasonLocked(const PriceProfileTarget& target) const;
    [[nodiscard]] std::vector<ArtifactSource> artifactSources() const;
    [[nodiscard]] SourceResult refreshFromSource(const ArtifactSource& source,
                                                 const std::vector<PriceProfileTarget>& targets) const;
    [[nodiscard]] std::filesystem::path cachePath(const std::string& artifactPath) const;
    void writeCache(const std::vector<Artifact>& artifacts) const;
};

// The process's catalog, shared by every estimate and refreshed by PriceCatalogService; rebuilt when
// pricing.storage_rates_api changes.
[[nodiscard]] std::shared_ptr<PriceCatalogStore> sharedPriceCatalog();

// "2026-12-12T12:30:00Z" (UTC, as the price bot writes it). nullopt for anything else.
[[nodiscard]] std::optional<PriceTime> parsePriceCatalogTime(const std::string& value);

} // namespace vh::storage::s3::pricing
