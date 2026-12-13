#pragma once

#include "config/Config.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"
#include "storage/s3/pricing/PriceCatalog.hpp"
#include "storage/s3/pricing/PriceCatalogBundle.hpp"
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
#include <span>
#include <string>
#include <vector>

namespace vh::storage::s3::pricing {

struct PriceCatalogProfileResult {
    bool ok{false};
    // Past the profile's expires_at (or stating none): the figures are still given, never as current prices.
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
    std::filesystem::path cache_root;          // one directory per publisher (see writePriceCatalogCache)
    PriceClock clock;                          // null: the system clock
    PriceCatalogTrust hosted;                  // the pinned keys: catalogs verified under them are `hosted`
    PriceCatalogTrust independent;             // the configured key, if any: catalogs verified under it are `independent`
    PriceCatalogTrust own;                     // the node publisher key: this node's own catalogs, `independent`
    // The managed price bot's state (null: as before it has run). Decides whether Sovereignty with Cloud Fallback may
    // fetch the hosted catalog, and words the reasons prices are unavailable.
    std::function<ManagedPriceBotStatus()> managed_bot;
    // A public key bound to an active API link or opt-in route. Never used for an HTTP fetch.
    std::function<std::string(const std::string&)> peer_key{};
};

// One provider in a status report.
struct PriceProviderStatus {
    std::string provider;
    std::string confirmed_at;       // the oldest provenance.retrieved_at among its profiles ("" when unknown)
    bool last_check_failed{false};  // any of its profiles: the publisher's latest check failed
    std::string failing_since;
};

// A cached catalog in a status report.
struct PriceCachedCatalogStatus {
    std::string publisher_id;
    CatalogOrigin origin{CatalogOrigin::Hosted};
    std::string catalog_version;
    std::string generated_at;
    bool authorized{false};  // the source policy permits using it
    bool active{false};      // the one estimates use
};

// `vh pricing status` / ws pricing.status: the policy, the switch, the active catalog and the plain state.
struct PriceSourceStatus {
    config::PricingSourcePolicy policy{config::PricingSourcePolicy::Undecided};
    bool disabled{false};               // pricing.enabled is false
    std::string state{"unavailable"};   // "current" | "stale" | "unavailable"
    std::string reason;                 // why stale or unavailable ("" when current)
    bool has_s3_upstream{false};
    bool acquisition_active{false};     // this node may fetch from the configured source now
    std::string acquisition_blocked;    // why not ("" when it may)
    std::string source_url;             // the configured source's bundle URL
    CatalogOrigin source_origin{CatalogOrigin::Hosted};
    std::string last_attempt_at;        // ISO 8601 UTC, "" when none since the daemon started
    std::string last_error;
    std::optional<PriceCachedCatalogStatus> active;
    std::string active_expires_at;      // the earliest expires_at among its profiles
    std::string active_prices_retrieved_at;
    std::vector<PriceProviderStatus> providers;
    std::vector<PriceCachedCatalogStatus> cached;
    ManagedPriceBotStatus managed_bot;  // this node's own price source
};

// Original wire bytes and their verified identity. Never install a relay copy in the estimate cache.
struct PriceArtifact {
    std::string bytes;
    std::string sha256;
    PriceTime expires;
    PriceCatalog catalog;
};

// The node's price catalogs (#547): verified catalogs in memory, one per publisher, mirrored on disk under the cache
// root and loaded from there once (verified again). Authorization is applied where a catalog is used: a lookup answers
// only from the freshest catalog the source policy permits (selectFreshestCatalog), so a hosted catalog cached before
// the operator chose Full Sovereignty is kept on disk and never used. Catalogs come from two places: the node's own
// managed price bot (PriceBotService hands each release to acceptOwnCatalog, verified under the node publisher key),
// and one GET of the bundle from the configured source (then its mirrors), made by PriceCatalogService only when the
// policy authorizes that source, this node has an S3 upstream and, for the hosted catalog, the node has no current
// catalog of its own or its price bot is failing (the hosted catalog is a fallback). Nothing that fails verification
// under the trusted keys is used, from the network, the price bot or the disk cache, and a failed fetch never replaces
// or removes a cached catalog.
class PriceCatalogStore final : public IPriceCatalogStore {
public:
    // Production: libcurl, <backing path>/price-cache/catalogs, the system clock, the pinned and configured keys.
    explicit PriceCatalogStore(config::PricingConfig config);
    PriceCatalogStore(config::PricingConfig config, PriceCatalogStoreDeps deps);

    [[nodiscard]] PriceCatalogProfileResult getProfile(
        const PriceProfileTarget& target,
        bool refreshSoon = false) override;

    // Why no fetch from the configured source may be made now (disabled, undecided, no upstream needs prices, Full
    // Sovereignty and the configured source is the hosted one, no usable key, no transport, or the hosted catalog is
    // not needed as a fallback: the node has a current catalog of its own and its price bot is not failing), or
    // nullopt when it may. `needed`: this node has an S3 upstream.
    [[nodiscard]] std::optional<std::string> acquisitionBlocked(bool needed);

    // A release the node's own price bot published (its catalog.bundle.json, exact bytes): verified under the node
    // publisher key exactly as a fetched bundle is verified (size, shape, every signature and hash), then stored as an
    // `independent` catalog through writePriceCatalogCache, unless it is older than the cached catalog of the same
    // publisher (rollback refused) or the policy permits no catalog at all. Never touches the network.
    [[nodiscard]] PriceCatalogRefreshResult acceptOwnCatalog(const std::string& bundleBytes);
    // The node publisher key this store trusts ("" when none).
    [[nodiscard]] std::string ownKeyId() const;

    // Network (the background refresher only): GET {source}/v1/catalog.bundle.json from the configured source, then
    // each mirror, until one serves a bundle that verifies, is authorized and is not older than the cached catalog of
    // the same publisher (rollback refused). Makes no request at all when acquisitionBlocked(needed).
    [[nodiscard]] PriceCatalogRefreshResult refresh(bool needed);

    // When the configured source next needs a fetch: PriceTime::min() (due) when no catalog of its publisher is
    // cached; otherwise when that catalog turns `interval` old, or comes within `expiryMargin` of its first expiry.
    [[nodiscard]] PriceTime refreshDueAt(std::chrono::seconds interval, std::chrono::seconds expiryMargin);

    // Whether a lookup asked for a refresh since the last call.
    [[nodiscard]] bool takeRefreshRequest();
    // Called, without blocking, when a lookup wants a fetch: wakes the background refresher.
    void setWakeHook(std::function<void()> hook);

    [[nodiscard]] PriceSourceStatus status(bool hasS3Upstream);

    // Discovery metadata only. The catalog worker checks the on-disk bundle, never the peer I/O threads.
    [[nodiscard]] std::map<std::string, PriceTime> availableBundles();

    // A scheduling hint alone can never turn off the local scraper.
    [[nodiscard]] bool coversStandby(const std::string& publisher, std::span<const PriceProfileTarget> targets);

    // Consumer path only. Persist verified files for estimates and rollback checks, never a new one-hop offer.
    [[nodiscard]] bool acceptPeerCatalog(const std::string& publisher, const std::string& bytes,
                                         std::span<const PriceProfileTarget> targets);

    // Peer reads use exactly the store's existing trust and origin policy. No network access or adoption.
    [[nodiscard]] bool permitsPeerAcquisition(const std::string& publisher);
    [[nodiscard]] bool permitsArtifact(const std::string& publisher) const;
    [[nodiscard]] std::shared_ptr<const PriceArtifact> localArtifact(const std::string& publisher);
    [[nodiscard]] std::shared_ptr<const PriceArtifact> verifyArtifact(const std::string& publisher, std::string bytes);
    [[nodiscard]] bool currentArtifact(const PriceArtifact& artifact);

    // The cached bundle of a publisher, byte for byte as fetched.
    [[nodiscard]] std::optional<std::filesystem::path> cachedBundlePath(const std::string& publisherId);

    [[nodiscard]] const config::PricingConfig& config() const noexcept { return config_; }
    [[nodiscard]] std::string activeGeneratedAt();
    [[nodiscard]] PriceTime now() const;

private:
    struct ArtifactSource {
        std::string base_url;
        std::string label;
    };

    config::PricingConfig config_;
    std::shared_ptr<HttpTransport> transport_;
    std::filesystem::path cacheRoot_;
    PriceClock clock_;
    PriceCatalogTrust hosted_;
    PriceCatalogTrust independent_;
    PriceCatalogTrust own_;
    std::function<ManagedPriceBotStatus()> managedBot_;
    std::function<std::string(const std::string&)> peerKey_;

    std::mutex adoptionMutex_;
    mutable std::mutex mutex_;
    std::map<std::string, PriceCatalog> catalogs_;  // by publisher id
    bool hydrated_{false};
    bool refreshRequested_{false};
    std::string lastError_;
    std::optional<PriceTime> lastAttemptAt_;
    std::function<void()> wake_;

    [[nodiscard]] const PriceCatalogTrust& sourceTrust() const;
    [[nodiscard]] std::vector<ArtifactSource> artifactSources() const;
    // The verified catalog in `files`, its origin decided by which trust verified it (the pinned set first).
    [[nodiscard]] std::optional<PriceCatalog> verifyFiles(const PriceCatalogFiles& files, std::string& error,
                                                            const std::string& publisher) const;
    [[nodiscard]] bool authorizedNow(const PriceCatalog& catalog) const;
    void loadPublisherLocked(const std::string& publisher);
    void hydrateLocked();
    [[nodiscard]] const PriceCatalog* activeLocked() const;
    [[nodiscard]] const PriceCatalog* sourceCatalogLocked() const;
    [[nodiscard]] std::string unavailableReasonLocked() const;
    [[nodiscard]] std::optional<std::string> acquisitionBlockedLocked(bool needed) const;
    [[nodiscard]] bool hasCurrentIndependentLocked() const;
    [[nodiscard]] ManagedPriceBotStatus managedBot() const;
    // Stores a verified, authorized catalog unless it is older than the cached one of its publisher: whether it
    // replaced the cached one, or nullopt with `error` set (rollback refused).
    [[nodiscard]] std::optional<bool> adopt(const PriceCatalog& catalog, const PriceCatalogFiles& files,
                                            const std::string& bundleBytes, std::string& error);
};

// The process's catalog store, shared by every estimate and refreshed by PriceCatalogService; rebuilt when
// config.pricing or the node publisher key (nodePublisherTrust) changes.
[[nodiscard]] std::shared_ptr<PriceCatalogStore> sharedPriceCatalog();

// Writes `files` (and the bundle's exact bytes, when given) as `publisherId`'s cached catalog under `cacheRoot`:
// <cacheRoot>/<publisherId>/<generation>/… then <cacheRoot>/<publisherId>/current naming the generation, replaced
// atomically, then older generations removed. A crash part way leaves the previous catalog current. Throws on I/O
// failure (the previous catalog is then still current).
void writePriceCatalogCache(const std::filesystem::path& cacheRoot,
                            const std::string& publisherId,
                            const PriceCatalogFiles& files,
                            const std::optional<std::string>& bundleBytes = std::nullopt);

} // namespace vh::storage::s3::pricing
