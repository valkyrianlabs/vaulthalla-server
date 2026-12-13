#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include "config/Registry.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "peer/Links.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"

#include <algorithm>
#include <ctime>
#include <fstream>
#include <paths.h>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace vh::storage::s3::pricing {
namespace {

constexpr const char* kPcsCurrentFile = "current";
constexpr const char* kPcsBundleFile = "catalog.bundle.json";

std::string pcsTrimTrailingSlash(std::string value) {
    while (!value.empty() && value.back() == '/') value.pop_back();
    return value;
}

std::string pcsTrimmed(std::string value) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' || value.back() == ' ')) value.pop_back();
    return value;
}

std::optional<std::string> pcsReadFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return std::nullopt;
    std::ostringstream out;
    out << input.rdbuf();
    return out.str();
}

std::string pcsReplyError(const HttpReply& reply) {
    if (!reply.error.empty()) return reply.error;
    return "HTTP " + std::to_string(reply.status);
}

std::span<const uint8_t> pcsBytes(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

std::string pcsIso(const PriceTime t) {
    const auto secs = std::chrono::system_clock::to_time_t(t);
    std::tm tm{};
    gmtime_r(&secs, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// The files of one cached generation, by manifest path; the bundle copy is not one of them.
PriceCatalogFiles pcsReadGeneration(const std::filesystem::path& genDir) {
    PriceCatalogFiles files;
    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(genDir, ec);
         !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const auto rel = std::filesystem::relative(it->path(), genDir, ec).generic_string();
        if (ec || rel == kPcsBundleFile) continue;
        if (!priceArtifactPathAllowed(rel)) throw std::runtime_error("unsafe cached file " + rel);
        auto bytes = pcsReadFile(it->path());
        if (!bytes) throw std::runtime_error("unreadable cached file " + rel);
        files.emplace(rel, std::move(*bytes));
    }
    if (ec) throw std::runtime_error(ec.message());
    return files;
}

} // namespace

void writePriceCatalogCache(const std::filesystem::path& cacheRoot,
                            const std::string& publisherId,
                            const PriceCatalogFiles& files,
                            const std::optional<std::string>& bundleBytes) {
    if (!priceArtifactPathAllowed(publisherId) || publisherId.find('/') != std::string::npos)
        throw std::runtime_error("invalid publisher id");
    std::string identity;
    for (const auto& [path, bytes] : files) identity += path + '\0' + vh::storage::s3::curl::sha256Hex(bytes) + '\n';
    const auto generation = "g-" + vh::storage::s3::curl::sha256Hex(identity).substr(0, 16);

    const auto dir = cacheRoot / publisherId;
    const auto genDir = dir / generation;
    const auto current = pcsReadFile(dir / kPcsCurrentFile);
    if (current && pcsTrimmed(*current) == generation && std::filesystem::exists(genDir / "manifest.json")) {
        // A generation first learned over a link can become a local source after an independent acquisition.
        if (bundleBytes && !std::filesystem::exists(genDir / kPcsBundleFile))
            vh::fs::ops::writeFileAtomic(genDir / kPcsBundleFile, pcsBytes(*bundleBytes));
        return;
    }

    std::error_code ec;
    std::filesystem::remove_all(genDir, ec);  // a half-written attempt at this generation, never the current one
    std::filesystem::create_directories(genDir);
    for (const auto& [path, bytes] : files) {
        if (!priceArtifactPathAllowed(path)) throw std::runtime_error("unsafe catalog path " + path);
        const auto target = genDir / path;
        std::filesystem::create_directories(target.parent_path());
        vh::fs::ops::writeFileAtomic(target, pcsBytes(bytes));
    }
    if (bundleBytes) vh::fs::ops::writeFileAtomic(genDir / kPcsBundleFile, pcsBytes(*bundleBytes));
    vh::fs::ops::writeFileAtomic(dir / kPcsCurrentFile, pcsBytes(generation));

    for (auto it = std::filesystem::directory_iterator(dir, ec); !ec && it != std::filesystem::directory_iterator();
         it.increment(ec)) {
        const auto name = it->path().filename().string();
        if (name == kPcsCurrentFile || name == generation) continue;
        std::error_code rm;
        std::filesystem::remove_all(it->path(), rm);
    }
}

PriceCatalogStore::PriceCatalogStore(config::PricingConfig config)
    : PriceCatalogStore(config, PriceCatalogStoreDeps{
        .transport = std::make_shared<CurlHttpTransport>(),
        .cache_root = paths::getBackingPath() / "price-cache" / "catalogs",
        .clock = {},
        .hosted = pinnedPriceCatalogTrust(),
        .independent = configuredPriceCatalogTrust(config.storage_rates_api),
        .own = nodePublisherTrust(),
        .managed_bot = [] { return managedPriceBotStatus(); },
        .peer_key = [](const std::string& id) {
            const auto links = peer::linkService();
            return links ? links->pricePublisher(id) : std::string{};
        }}) {}

PriceCatalogStore::PriceCatalogStore(config::PricingConfig config, PriceCatalogStoreDeps deps)
    : config_(std::move(config)),
      transport_(std::move(deps.transport)),
      cacheRoot_(std::move(deps.cache_root)),
      clock_(deps.clock ? std::move(deps.clock) : PriceClock{[] { return std::chrono::system_clock::now(); }}),
      hosted_(std::move(deps.hosted)),
      independent_(std::move(deps.independent)),
      own_(std::move(deps.own)),
      managedBot_(std::move(deps.managed_bot)),
      peerKey_(std::move(deps.peer_key)) {}

std::string PriceCatalogStore::ownKeyId() const { return own_.key_ids.empty() ? std::string{} : own_.key_ids.front(); }

ManagedPriceBotStatus PriceCatalogStore::managedBot() const { return managedBot_ ? managedBot_() : ManagedPriceBotStatus{}; }

bool PriceCatalogStore::hasCurrentIndependentLocked() const {
    const auto now = clock_();
    for (const auto& [_, catalog] : catalogs_) {
        if (catalog.origin != CatalogOrigin::Independent || !authorizedNow(catalog)) continue;
        if (const auto expires = catalog.expiresAt(); expires && now < *expires) return true;
    }
    return false;
}

PriceTime PriceCatalogStore::now() const { return clock_(); }

const PriceCatalogTrust& PriceCatalogStore::sourceTrust() const {
    return remoteSourceOrigin(config_.storage_rates_api) == CatalogOrigin::Independent ? independent_ : hosted_;
}

std::vector<PriceCatalogStore::ArtifactSource> PriceCatalogStore::artifactSources() const {
    const auto& api = config_.storage_rates_api;
    std::vector<ArtifactSource> sources;
    sources.push_back({.base_url = pcsTrimTrailingSlash(api.base_url.empty() ? std::string{kDefaultStorageRatesApiBaseUrl}
                                                                              : api.base_url),
                       .label = kCatalogSourceApi});
    for (const auto& fallback : api.fallback_artifact_base_urls)
        if (!fallback.empty()) sources.push_back({.base_url = pcsTrimTrailingSlash(fallback), .label = kCatalogSourceFallback});
    // Full Sovereignty never contacts Vaulthalla Cloud, whatever key a URL is configured with.
    if (config_.source_policy == config::PricingSourcePolicy::Sovereign)
        std::erase_if(sources, [](const ArtifactSource& s) { return isVaulthallaCloudUrl(s.base_url); });
    return sources;
}

std::optional<std::string> PriceCatalogStore::acquisitionBlocked(const bool needed) {
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    return acquisitionBlockedLocked(needed);
}

std::optional<std::string> PriceCatalogStore::acquisitionBlockedLocked(const bool needed) const {
    if (auto blocker = pricingPolicyBlocker(config_)) return blocker;
    if (!needed) return std::string("no S3 upstream on this node needs prices");
    const auto origin = remoteSourceOrigin(config_.storage_rates_api);
    if (!catalogOriginAuthorized(config_, origin))
        return std::string("Full Sovereignty never uses the configured source, Vaulthalla Cloud's hosted catalog: this "
                           "node's own price bot is its source");
    if (artifactSources().empty())
        return "the configured price source (" + config_.storage_rates_api.base_url +
               ") is Vaulthalla Cloud's, which Full Sovereignty never contacts";
    if (!sourceTrust().usable())
        return sourceTrust().error.empty() ? std::string("no price catalog signing key is trusted") : sourceTrust().error;
    if (!transport_) return std::string("no transport");
    // Sovereignty with Cloud Fallback: the hosted catalog is fetched only while the node has no current catalog of its
    // own, or its price bot is failing.
    if (origin == CatalogOrigin::Hosted && hasCurrentIndependentLocked() && !managedPriceBotFailing(managedBot()))
        return std::string("this node's own price bot provides current prices: the hosted catalog is fetched only "
                           "while it cannot");
    return std::nullopt;
}

std::optional<PriceCatalog> PriceCatalogStore::verifyFiles(const PriceCatalogFiles& files, std::string& error,
                                                            const std::string& publisher) const {
    // A route cannot reclassify Cloud, authorize an HTTP source or nominate a different key for this id.
    const PriceCatalogTrust paired = [&]() -> PriceCatalogTrust {
        if (!peerKey_ || !hosted_.error.empty() || hosted_.hasKey(publisher) || independent_.hasKey(publisher) || own_.hasKey(publisher)) return {};
        const auto pem = peerKey_(publisher);
        if (pem.empty() || priceKeyId(pem) != publisher) return {};
        return priceCatalogTrustFromPem({pem}, "paired price publisher");
    }();
    for (const auto* trust : {&hosted_, &independent_, &own_, &paired}) {
        if (!trust->usable()) continue;
        try {
            auto catalog = verifyPriceCatalogFiles(files, *trust);
            catalog.origin = trust == &hosted_ ? CatalogOrigin::Hosted : CatalogOrigin::Independent;
            return catalog;
        } catch (const std::exception& e) {
            error = e.what();
        }
    }
    if (error.empty()) error = "no price catalog signing key is trusted";
    return std::nullopt;
}

void PriceCatalogStore::hydrateLocked() {
    if (hydrated_) return;
    hydrated_ = true;
    std::error_code ec;
    if (!std::filesystem::is_directory(cacheRoot_, ec)) return;
    for (auto it = std::filesystem::directory_iterator(cacheRoot_, ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
        if (!it->is_directory(ec)) continue;
        loadPublisherLocked(it->path().filename().string());
    }
}

void PriceCatalogStore::loadPublisherLocked(const std::string& publisher) {
    if (publisher.size() != 64 || publisher.find_first_not_of("0123456789abcdef") != std::string::npos ||
        catalogs_.contains(publisher)) return;
    const auto dir = cacheRoot_ / publisher;
    const auto current = pcsReadFile(dir / kPcsCurrentFile);
    if (!current) return;
    const auto generation = pcsTrimmed(*current);
    if (!priceArtifactPathAllowed(generation) || generation.find('/') != std::string::npos) return;
    try {
        std::string error;
        auto catalog = verifyFiles(pcsReadGeneration(dir / generation), error, publisher);
        if (!catalog) throw std::runtime_error(error);
        if (catalog->publisher_id != publisher) throw std::runtime_error("published by another key");
        catalog->source = kCatalogSourceDiskCache;
        catalogs_[publisher] = std::move(*catalog);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[PriceCatalog] Ignoring the cached price catalog of {}: {}", publisher, e.what());
    }
}

bool PriceCatalogStore::authorizedNow(const PriceCatalog& catalog) const {
    return catalogOriginAuthorized(config_, catalog.origin) && permitsArtifact(catalog.publisher_id);
}

const PriceCatalog* PriceCatalogStore::activeLocked() const {
    std::vector<const PriceCatalog*> authorized;
    std::vector<CatalogFreshness> candidates;
    const auto currentTime = clock_();
    bool haveCurrent = false;
    for (const auto& [publisher, catalog] : catalogs_) {
        if (!authorizedNow(catalog)) continue;
        // Publication order cannot make expired prices preferable to a still-current catalog.
        const auto expiry = catalog.expiresAt();
        const bool current = expiry && *expiry > currentTime;
        if (!current && haveCurrent) continue;
        if (current && !haveCurrent) {
            authorized.clear();
            candidates.clear();
            haveCurrent = true;
        }
        authorized.push_back(&catalog);
        candidates.push_back({.publisher_id = publisher,
                              .prices_retrieved_at = catalog.pricesRetrievedAt(),
                              .generated_at = parsePriceCatalogTime(catalog.generated_at)});
    }
    const auto best = selectFreshestCatalog(candidates);
    return best ? authorized[*best] : nullptr;
}

const PriceCatalog* PriceCatalogStore::sourceCatalogLocked() const {
    const PriceCatalog* newest = nullptr;
    for (const auto& [publisher, catalog] : catalogs_)
        if (sourceTrust().hasKey(publisher) && (!newest || catalogOlderThan(*newest, catalog))) newest = &catalog;
    return newest;
}

std::string PriceCatalogStore::unavailableReasonLocked() const {
    if (auto blocker = pricingPolicyBlocker(config_)) return "prices unavailable: " + *blocker;
    const auto own = managedPriceBotUnavailableReason(managedBot());
    // Full Sovereignty with the hosted catalog configured as the remote source: the node's own price bot is the source.
    if (!catalogOriginAuthorized(config_, remoteSourceOrigin(config_.storage_rates_api))) return "prices unavailable: " + own;
    if (auto blocked = acquisitionBlockedLocked(true)) return "prices unavailable: " + *blocked + "; " + own;
    if (!lastError_.empty())
        return "prices unavailable: the last price catalog fetch failed (" + lastError_ + "); " + own;
    return "prices unavailable: the price catalog is being fetched in the background; " + own;
}

PriceCatalogProfileResult PriceCatalogStore::getProfile(const PriceProfileTarget& target, const bool refreshSoon) {
    PriceCatalogProfileResult out;
    std::function<void()> wake;
    {
        std::scoped_lock lock(mutex_);
        hydrateLocked();
        const bool mayAcquire = !acquisitionBlockedLocked(true);
        if (refreshSoon && mayAcquire) {
            refreshRequested_ = true;
            wake = wake_;
        }

        const auto* active = activeLocked();
        if (!active) {
            out.error = unavailableReasonLocked();
            if (mayAcquire) wake = wake_;
        } else if (const auto profile = active->lookup(target); !profile) {
            out.error = "pricing profile not found in catalog: " + target.profileId();
        } else {
            const auto now = clock_();
            out.ok = true;
            out.signature_verified = true;
            out.source = active->source;
            out.profile = *profile;

            if (const auto published = parsePriceCatalogTime(active->generated_at))
                out.age_seconds = std::max<std::int64_t>(
                    0, std::chrono::duration_cast<std::chrono::seconds>(now - *published).count());

            // Stats never fake health: prices past their stated validity are given, but never as current ones. A
            // relayed or re-fetched catalog never extends this: it is the profile's own expires_at.
            if (const auto expires = parsePriceCatalogTime(profile->expires_at); !expires) {
                out.stale = true;
                out.stale_reason = "the price catalog states no valid expiry, so its prices cannot be confirmed current";
            } else if (now >= *expires) {
                out.stale = true;
                out.stale_reason = "the price catalog expired at " + profile->expires_at;
            }

            if (profile->latest_attempt_failed) {
                std::string note = profile->provider_id + " prices last confirmed " +
                    (profile->retrieved_at.empty() ? std::string("at an unknown time") : profile->retrieved_at);
                if (!profile->failing_since.empty())
                    note += ": the price bot has failed to check them since " + profile->failing_since;
                out.notes.push_back(std::move(note));
            }
        }
    }
    if (wake) wake();
    return out;
}

PriceCatalogRefreshResult PriceCatalogStore::refresh(const bool needed) {
    PriceCatalogRefreshResult failure;
    if (auto blocked = acquisitionBlocked(needed)) {
        failure.error = *blocked;
        return failure;
    }
    {
        std::scoped_lock lock(mutex_);
        hydrateLocked();
        lastAttemptAt_ = clock_();
    }

    std::string lastError;
    for (const auto& source : artifactSources()) {
        const auto url = source.base_url + "/" + kPriceCatalogBundlePath;
        const auto fail = [&](const std::string& why) {
            lastError = source.label + ": " + why;
            log::Registry::storage()->warn("[PriceCatalog] Price catalog source {} failed: {}", url, why);
        };
        const auto reply = transport_->get(url, config_.storage_rates_api.timeout_ms);
        ++failure.requests;
        failure.urls.push_back(url);
        if (!reply.ok()) {
            fail("bundle fetch failed: " + pcsReplyError(reply));
            continue;
        }
        if (reply.body.size() > kPriceCatalogBundleMaxBytes) {
            fail("price catalog bundle larger than " + std::to_string(kPriceCatalogBundleMaxBytes) + " bytes");
            continue;
        }

        PriceCatalogFiles files;
        PriceCatalog catalog;
        try {
            files = unpackPriceCatalogBundle(reply.body);
            catalog = verifyPriceCatalogFiles(files, sourceTrust());
        } catch (const std::exception& e) {
            fail(e.what());
            continue;
        }
        catalog.origin = hosted_.hasKey(catalog.publisher_id) ? CatalogOrigin::Hosted
                                                              : remoteSourceOrigin(config_.storage_rates_api);
        catalog.source = source.label;
        if (!catalogOriginAuthorized(config_, catalog.origin)) {
            fail("a catalog published by Vaulthalla Cloud's key is not authorized under " +
                 pricingPolicyLabel(config_.source_policy));
            continue;
        }

        std::string refused;
        const auto changed = adopt(catalog, files, reply.body, refused);
        if (!changed) {
            fail(refused);
            continue;
        }

        std::scoped_lock lock(mutex_);
        lastError_.clear();
        auto result = std::move(failure);
        result.ok = true;
        result.changed = *changed;
        result.error.clear();
        result.source = source.label;
        result.catalog = std::move(catalog);
        return result;
    }

    failure.error = lastError.empty() ? "no price catalog source" : lastError;
    std::scoped_lock lock(mutex_);
    lastError_ = failure.error;
    return failure;
}

std::optional<bool> PriceCatalogStore::adopt(const PriceCatalog& catalog, const PriceCatalogFiles& files,
                                             const std::string& bundleBytes, std::string& error) {
    // Check, replace on disk and publish in the same order even when the managed bot also publishes.
    std::scoped_lock adopting(adoptionMutex_);
    if (!authorizedNow(catalog)) {
        error = "the price publisher is no longer authorized";
        return std::nullopt;
    }
    bool same = false;
    {
        std::scoped_lock lock(mutex_);
        if (const auto cached = catalogs_.find(catalog.publisher_id); cached != catalogs_.end()) {
            if (catalogOlderThan(catalog, cached->second)) {
                error = "refused an older catalog (generated " + catalog.generated_at + ", version " +
                        catalog.catalog_version + ") than the cached one of the same publisher (generated " +
                        cached->second.generated_at + ", version " + cached->second.catalog_version + ")";
                return std::nullopt;
            }
            same = !catalogOlderThan(cached->second, catalog);
        }
    }
    const bool peer = catalog.source == kCatalogSourcePeer;
    if (!same || (!peer && !cachedBundlePath(catalog.publisher_id))) {
        try {
            // Retain the signed files but never reset discovery distance by exporting a consumed peer bundle.
            writePriceCatalogCache(cacheRoot_, catalog.publisher_id, files, peer ? std::nullopt : std::optional{bundleBytes});
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[PriceCatalog] Could not cache the price catalog under {}: {}",
                                           cacheRoot_.string(), e.what());
        }
        std::scoped_lock lock(mutex_);
        catalogs_[catalog.publisher_id] = catalog;
    }
    return !same;
}

bool PriceCatalogStore::permitsPeerAcquisition(const std::string& publisher) {
    if (publisher == ownKeyId() || !permitsArtifact(publisher)) return false;
    if (!hosted_.hasKey(publisher)) return true;
    // The transport cannot turn a fallback publisher into a primary.
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    return !hasCurrentIndependentLocked() || managedPriceBotFailing(managedBot());
}

bool PriceCatalogStore::coversStandby(const std::string& publisher, std::span<const PriceProfileTarget> targets) {
    if (targets.empty() || !permitsArtifact(publisher) || hosted_.hasKey(publisher) || own_.hasKey(publisher) ||
        !catalogOriginAuthorized(config_, CatalogOrigin::Independent)) return false;
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    const auto it = catalogs_.find(publisher);
    if (it == catalogs_.end() || it->second.origin != CatalogOrigin::Independent) return false;
    const auto expiry = it->second.expiresAt();
    if (!expiry || *expiry <= now() + std::chrono::hours(12)) return false;
    return std::ranges::all_of(targets, [&](const auto& target) {
        const auto profile = it->second.lookup(target);
        return profile && !profile->latest_attempt_failed;
    });
}

bool PriceCatalogStore::acceptPeerCatalog(const std::string& publisher, const std::string& bytes,
                                          const std::span<const PriceProfileTarget> targets) {
    if (targets.empty() || !permitsPeerAcquisition(publisher)) return false;
    auto verified = verifyArtifact(publisher, bytes);
    if (!verified || !std::ranges::all_of(targets, [&](const auto& target) { return verified->catalog.has(target); }))
        return false;
    auto catalog = verified->catalog;
    catalog.source = kCatalogSourcePeer;
    std::string error;
    if (!adopt(catalog, unpackPriceCatalogBundle(bytes), bytes, error)) return false;
    std::scoped_lock lock(mutex_);
    lastAttemptAt_ = clock_();
    lastError_.clear();
    return true;
}

PriceCatalogRefreshResult PriceCatalogStore::acceptOwnCatalog(const std::string& bundleBytes) {
    PriceCatalogRefreshResult out;
    out.source = kCatalogSourceManaged;
    if (auto blocker = pricingPolicyBlocker(config_)) {
        out.error = *blocker;
        return out;
    }
    if (!own_.usable()) {
        out.error = "this node's price catalog publisher key is not loaded";
        return out;
    }
    if (bundleBytes.size() > kPriceCatalogBundleMaxBytes) {
        out.error = "price catalog bundle larger than " + std::to_string(kPriceCatalogBundleMaxBytes) + " bytes";
        return out;
    }
    {
        std::scoped_lock lock(mutex_);
        hydrateLocked();
    }
    PriceCatalogFiles files;
    PriceCatalog catalog;
    try {
        files = unpackPriceCatalogBundle(bundleBytes);
        catalog = verifyPriceCatalogFiles(files, own_);
    } catch (const std::exception& e) {
        out.error = e.what();
        return out;
    }
    catalog.origin = CatalogOrigin::Independent;
    catalog.source = kCatalogSourceManaged;
    const auto changed = adopt(catalog, files, bundleBytes, out.error);
    if (!changed) return out;
    out.ok = true;
    out.changed = *changed;
    out.catalog = std::move(catalog);
    return out;
}

PriceTime PriceCatalogStore::refreshDueAt(const std::chrono::seconds interval, const std::chrono::seconds expiryMargin) {
    constexpr auto kDueNow = PriceTime::min();
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    const auto* catalog = sourceCatalogLocked();
    if (!catalog) return kDueNow;
    const auto published = parsePriceCatalogTime(catalog->generated_at);
    const auto expires = catalog->expiresAt();
    if (!published || !expires) return kDueNow;
    return std::min(*published + interval, *expires - expiryMargin);
}

bool PriceCatalogStore::takeRefreshRequest() {
    std::scoped_lock lock(mutex_);
    return std::exchange(refreshRequested_, false);
}

void PriceCatalogStore::setWakeHook(std::function<void()> hook) {
    std::scoped_lock lock(mutex_);
    wake_ = std::move(hook);
}

std::string PriceCatalogStore::activeGeneratedAt() {
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    const auto* active = activeLocked();
    return active ? active->generated_at : std::string{};
}

std::optional<std::filesystem::path> PriceCatalogStore::cachedBundlePath(const std::string& publisherId) {
    if (!priceArtifactPathAllowed(publisherId) || publisherId.find('/') != std::string::npos) return std::nullopt;
    const auto current = pcsReadFile(cacheRoot_ / publisherId / kPcsCurrentFile);
    if (!current) return std::nullopt;
    const auto generation = pcsTrimmed(*current);
    if (!priceArtifactPathAllowed(generation) || generation.find('/') != std::string::npos) return std::nullopt;
    const auto path = cacheRoot_ / publisherId / generation / kPcsBundleFile;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) return std::nullopt;
    return path;
}

std::map<std::string, PriceTime> PriceCatalogStore::availableBundles() {
    std::map<std::string, PriceTime> out;
    if (pricingPolicyBlocker(config_)) return out;
    std::vector<std::string> ids;
    {
        std::scoped_lock lock(mutex_);
        hydrateLocked();
        for (const auto& [id, catalog] : catalogs_)
            if (authorizedNow(catalog)) ids.push_back(id);
    }
    for (const auto& id : ids)
        if (const auto artifact = localArtifact(id)) out.emplace(id, artifact->expires);
    return out;
}

bool PriceCatalogStore::permitsArtifact(const std::string& publisher) const {
    if (hosted_.hasKey(publisher)) return catalogOriginAuthorized(config_, CatalogOrigin::Hosted);
    if (!catalogOriginAuthorized(config_, CatalogOrigin::Independent)) return false;
    if (independent_.hasKey(publisher) || own_.hasKey(publisher)) return true;
    if (!peerKey_ || !hosted_.error.empty() || publisher.size() != 64) return false;
    const auto pem = peerKey_(publisher);
    return !pem.empty() && priceKeyId(pem) == publisher;
}

bool PriceCatalogStore::currentArtifact(const PriceArtifact& artifact) {
    if (artifact.expires <= now() || !authorizedNow(artifact.catalog)) return false;
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    // A paired key can arrive after initial disk hydration. Re-check that publisher's rollback floor.
    loadPublisherLocked(artifact.catalog.publisher_id);
    const auto it = catalogs_.find(artifact.catalog.publisher_id);
    return it == catalogs_.end() || !catalogOlderThan(artifact.catalog, it->second);
}

std::shared_ptr<const PriceArtifact> PriceCatalogStore::verifyArtifact(const std::string& publisher, std::string bytes) {
    if (!permitsArtifact(publisher) || bytes.empty() || bytes.size() > kPriceCatalogBundleMaxBytes) return {};
    try {
        std::string error;
        auto catalog = verifyFiles(unpackPriceCatalogBundle(bytes), error, publisher);
        if (!catalog || catalog->publisher_id != publisher) return {};
        const auto expires = catalog->expiresAt();
        if (!expires) return {};
        auto digest = curl::sha256Hex(bytes);
        auto artifact = std::make_shared<PriceArtifact>(std::move(bytes), std::move(digest), *expires, std::move(*catalog));
        if (currentArtifact(*artifact)) return artifact;
    } catch (const std::exception&) {
        // A malformed bundle does not invalidate local estimates.
    }
    return {};
}

std::shared_ptr<const PriceArtifact> PriceCatalogStore::localArtifact(const std::string& publisher) {
    if (!permitsArtifact(publisher)) return {};
    const auto path = cachedBundlePath(publisher);
    std::error_code ec;
    if (!path || std::filesystem::file_size(*path, ec) > kPriceCatalogBundleMaxBytes || ec) return {};
    auto bytes = pcsReadFile(*path);
    return bytes ? verifyArtifact(publisher, std::move(*bytes)) : nullptr;
}

PriceSourceStatus PriceCatalogStore::status(const bool hasS3Upstream) {
    PriceSourceStatus out;
    out.policy = config_.source_policy;
    out.disabled = !config_.enabled;
    out.has_s3_upstream = hasS3Upstream;
    out.source_origin = remoteSourceOrigin(config_.storage_rates_api);
    const auto sources = artifactSources();
    out.source_url = sources.empty() ? std::string{} : sources.front().base_url + "/" + kPriceCatalogBundlePath;
    out.managed_bot = managedBot();

    std::scoped_lock lock(mutex_);
    hydrateLocked();
    const auto blocked = acquisitionBlockedLocked(hasS3Upstream);
    out.acquisition_active = !blocked;
    out.acquisition_blocked = blocked.value_or("");
    if (lastAttemptAt_) out.last_attempt_at = pcsIso(*lastAttemptAt_);
    out.last_error = lastError_;
    const auto* active = activeLocked();
    for (const auto& [publisher, catalog] : catalogs_) {
        out.cached.push_back({.publisher_id = publisher,
                              .origin = catalog.origin,
                              .catalog_version = catalog.catalog_version,
                              .generated_at = catalog.generated_at,
                              .authorized = authorizedNow(catalog),
                              .active = &catalog == active});
        if (&catalog == active) out.active = out.cached.back();
    }

    if (!active) {
        out.state = "unavailable";
        out.reason = unavailableReasonLocked();
        return out;
    }

    const auto expires = active->expiresAt();
    if (expires) out.active_expires_at = pcsIso(*expires);
    if (const auto retrieved = active->pricesRetrievedAt()) out.active_prices_retrieved_at = pcsIso(*retrieved);

    std::map<std::string, PriceProviderStatus> providers;
    for (const auto& [_, profile] : active->profiles()) {
        auto& p = providers[profile.provider_id];
        p.provider = profile.provider_id;
        if (!profile.retrieved_at.empty() && (p.confirmed_at.empty() || profile.retrieved_at < p.confirmed_at))
            p.confirmed_at = profile.retrieved_at;
        if (profile.latest_attempt_failed) {
            p.last_check_failed = true;
            if (p.failing_since.empty() || (!profile.failing_since.empty() && profile.failing_since < p.failing_since))
                p.failing_since = profile.failing_since;
        }
    }
    for (auto& [_, p] : providers) out.providers.push_back(std::move(p));

    if (!expires) {
        out.state = "stale";
        out.reason = "the price catalog states no valid expiry, so its prices cannot be confirmed current";
    } else if (clock_() >= *expires) {
        out.state = "stale";
        out.reason = "the price catalog expired at " + out.active_expires_at;
    } else {
        out.state = "current";
    }
    return out;
}

std::shared_ptr<PriceCatalogStore> sharedPriceCatalog() {
    static std::mutex mutex;
    static std::shared_ptr<PriceCatalogStore> store;
    const auto config = config::Registry::servicePolicy().pricing;
    std::scoped_lock lock(mutex);
    const auto own = nodePublisherTrust();
    const auto ownKey = own.key_ids.empty() ? std::string{} : own.key_ids.front();
    if (!store || store->config() != config || store->ownKeyId() != ownKey)
        store = std::make_shared<PriceCatalogStore>(config);
    return store;
}

} // namespace vh::storage::s3::pricing
