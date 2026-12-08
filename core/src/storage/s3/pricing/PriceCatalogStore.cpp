#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include "config/Registry.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "storage/s3/curl/helpers.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <nlohmann/json.hpp>
#include <paths.h>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace vh::storage::s3::pricing {
namespace {

std::string pcsTrimTrailingSlash(std::string value) {
    while (!value.empty() && value.back() == '/') value.pop_back();
    return value;
}

std::string pcsJoinUrl(const std::string& baseUrl, const std::string& path) {
    return pcsTrimTrailingSlash(baseUrl) + "/" + path;
}

std::string pcsPrimaryArtifactBaseUrl(const config::StorageRatesApiConfig& config) {
    auto base = pcsTrimTrailingSlash(config.base_url.empty() ? std::string{kDefaultStorageRatesApiBaseUrl} : config.base_url);
    if (base.ends_with("/v1/artifacts")) return base;
    return base + "/v1/artifacts";
}

std::optional<std::string> pcsReadFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return std::nullopt;
    std::ostringstream out;
    out << input.rdbuf();
    return out.str();
}

// A manifest href: relative, '/'-separated segments of [A-Za-z0-9._-], none "." or "..".
bool pcsArtifactPathAllowed(const std::string& artifactPath) {
    if (artifactPath.empty() || artifactPath.front() == '/') return false;
    std::string segment;
    const auto segmentOk = [](const std::string& value) {
        if (value.empty() || value == "." || value == "..") return false;
        return std::ranges::all_of(value, [](const char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                ch == '-' || ch == '_' || ch == '.';
        });
    };
    for (const auto ch : artifactPath) {
        if (ch == '/') {
            if (!segmentOk(segment)) return false;
            segment.clear();
        } else {
            segment.push_back(ch);
        }
    }
    return segmentOk(segment);
}

std::string pcsReplyError(const HttpReply& reply) {
    if (!reply.error.empty()) return reply.error;
    return "HTTP " + std::to_string(reply.status);
}

struct PcsManifestEntry {
    std::string href;
    std::string sha256;
};

struct PcsManifest {
    PriceCatalog catalog;
    std::map<std::string, PcsManifestEntry> entries;  // by profile id
};

// The verified manifest's bytes → its identity and profile list. Throws on a malformed manifest.
PcsManifest pcsParseManifest(const std::string& payload) {
    const auto manifest = nlohmann::json::parse(payload);
    if (!manifest.is_object() || manifest.value("kind", "") != "vaulthalla.price_manifest")
        throw std::runtime_error("invalid price manifest kind");
    PcsManifest out;
    out.catalog.catalog_version = manifest.value("catalog_version", "");
    out.catalog.generated_at = manifest.value("generated_at", "");
    const auto profiles = manifest.find("profiles");
    if (profiles == manifest.end() || !profiles->is_array()) throw std::runtime_error("price manifest lists no profiles");
    for (const auto& ref : *profiles) {
        if (!ref.is_object()) throw std::runtime_error("malformed price manifest profile entry");
        const auto id = ref.value("profile_id", "");
        const auto href = ref.value("href", "");
        const auto sha = ref.value("sha256", "");
        if (id.empty() || href.empty() || sha.empty())
            throw std::runtime_error("price manifest profile entry lacks profile_id, href or sha256");
        if (!pcsArtifactPathAllowed(href)) throw std::runtime_error("price manifest profile entry has unsafe href: " + href);
        out.catalog.listed.insert(id);
        out.entries[id] = {.href = href, .sha256 = sha};
    }
    return out;
}

// A profile's bytes, verified by the caller → the profile, after checking them against the manifest entry.
RatingProfile pcsParseProfile(const std::string& id, const PcsManifestEntry& entry, const std::string& payload) {
    if (vh::storage::s3::curl::sha256Hex(payload) != entry.sha256)
        throw std::runtime_error("profile hash mismatch: " + entry.href);
    auto profile = RatingProfile::parse(nlohmann::json::parse(payload));
    if (profile.profile_id != id) throw std::runtime_error("profile " + entry.href + " is not " + id);
    return profile;
}

std::vector<PriceProfileTarget> pcsUnique(std::vector<PriceProfileTarget> targets) {
    std::vector<PriceProfileTarget> out;
    std::set<std::string> seen;
    for (auto& t : targets)
        if (seen.insert(t.profileId()).second) out.push_back(std::move(t));
    return out;
}

std::span<const uint8_t> pcsBytes(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

} // namespace

std::optional<PriceTime> parsePriceCatalogTime(const std::string& value) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0, consumed = 0;
    if (value.size() != 20 ||
        std::sscanf(value.c_str(), "%4d-%2d-%2dT%2d:%2d:%2dZ%n", &y, &mo, &d, &h, &mi, &s, &consumed) != 6 ||
        consumed != 20)
        return std::nullopt;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return std::nullopt;
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return std::chrono::system_clock::from_time_t(timegm(&tm));
}

PriceCatalogStore::PriceCatalogStore(config::StorageRatesApiConfig config)
    : PriceCatalogStore(config, PriceCatalogStoreDeps{
        .transport = std::make_shared<CurlHttpTransport>(),
        .cache_root = paths::getBackingPath() / "price-cache" / "artifacts",
        .clock = {},
        .trust = priceCatalogTrustFor(config)}) {}

PriceCatalogStore::PriceCatalogStore(config::StorageRatesApiConfig config, PriceCatalogStoreDeps deps)
    : config_(std::move(config)),
      transport_(std::move(deps.transport)),
      cacheRoot_(std::move(deps.cache_root)),
      clock_(deps.clock ? std::move(deps.clock) : PriceClock{[] { return std::chrono::system_clock::now(); }}),
      trust_(std::move(deps.trust)) {}

PriceTime PriceCatalogStore::now() const { return clock_(); }

PriceCatalogProfileResult PriceCatalogStore::getProfile(const PriceProfileTarget& target, const bool refreshSoon) {
    PriceCatalogProfileResult out;
    std::function<void()> wake;
    {
        std::scoped_lock lock(mutex_);
        hydrateLocked();
        if (refreshSoon && config_.fetch_enabled) {
            refreshRequested_ = true;
            wake = wake_;
        }

        const auto profile = catalog_.lookup(target);
        if (!profile) {
            out.error = missingReasonLocked(target);
            if (config_.fetch_enabled && trust_.usable() && wanted_.emplace(target.profileId(), target).second)
                wake = wake_;
        } else {
            const auto now = clock_();
            out.ok = true;
            out.signature_verified = true;
            out.source = catalog_.source;
            out.profile = *profile;

            if (const auto published = parsePriceCatalogTime(catalog_.generated_at))
                out.age_seconds = std::max<std::int64_t>(
                    0, std::chrono::duration_cast<std::chrono::seconds>(now - *published).count());

            // Stats never fake health: prices past their stated validity are given, but never as current ones.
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

std::string PriceCatalogStore::missingReasonLocked(const PriceProfileTarget& target) const {
    const auto id = target.profileId();
    if (!catalog_.listed.empty() && !catalog_.lists(target)) return "pricing profile not found in catalog: " + id;
    if (!config_.fetch_enabled)
        return "prices unavailable: fetching is turned off (pricing.storage_rates_api.fetch_enabled) and no cached "
               "price catalog has " + id;
    if (!trust_.usable()) return "prices unavailable: " + trust_.error;
    if (!lastError_.empty())
        return "prices unavailable for " + id + ": the last price catalog fetch failed (" + lastError_ + ")";
    return "prices unavailable for " + id + ": the price catalog is being fetched in the background";
}

void PriceCatalogStore::hydrateLocked() {
    if (hydrated_) return;
    hydrated_ = true;

    const auto manifestPayload = pcsReadFile(cachePath("manifest.json"));
    const auto manifestSignature = pcsReadFile(cachePath("manifest.json.sig"));
    if (!manifestPayload) return;

    std::string error;
    if (!manifestSignature || !verifyPriceArtifact(trust_, *manifestPayload, *manifestSignature, error)) {
        log::Registry::storage()->warn("[PriceCatalog] Ignoring the cached price catalog: manifest {}",
                                       manifestSignature ? error : std::string("signature missing"));
        return;
    }

    PcsManifest manifest;
    try {
        manifest = pcsParseManifest(*manifestPayload);
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[PriceCatalog] Ignoring the cached price catalog: {}", e.what());
        return;
    }

    // Only the profiles this node fetched are cached; each is verified again and must match the manifest.
    for (const auto& [id, entry] : manifest.entries) {
        const auto payload = pcsReadFile(cachePath(entry.href));
        if (!payload) continue;
        const auto signature = pcsReadFile(cachePath(entry.href + ".sig"));
        if (!signature || !verifyPriceArtifact(trust_, *payload, *signature, error)) {
            log::Registry::storage()->warn("[PriceCatalog] Ignoring cached profile {}: {}", entry.href,
                                           signature ? error : std::string("signature missing"));
            continue;
        }
        try {
            manifest.catalog.put(pcsParseProfile(id, entry, *payload));
        } catch (const std::exception& e) {
            log::Registry::storage()->warn("[PriceCatalog] Ignoring cached profile {}: {}", entry.href, e.what());
        }
    }

    manifest.catalog.source = kCatalogSourceDiskCache;
    catalog_ = std::move(manifest.catalog);
}

PriceCatalogRefreshResult PriceCatalogStore::refresh(const std::vector<PriceProfileTarget>& requested) {
    PriceCatalogRefreshResult failure;
    if (!config_.fetch_enabled) {
        failure.error = "fetching is turned off (pricing.storage_rates_api.fetch_enabled)";
        return failure;
    }
    if (!trust_.usable()) {
        failure.error = trust_.error;
        return failure;
    }
    if (!transport_) {
        failure.error = "no transport";
        return failure;
    }

    auto targets = requested;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [_, t] : wanted_) targets.push_back(t);
    }
    targets = pcsUnique(std::move(targets));
    if (targets.empty()) {
        failure.error = "no upstream needs prices";
        return failure;
    }

    std::size_t requests = 0;
    std::string lastError;
    for (const auto& source : artifactSources()) {
        auto attempt = refreshFromSource(source, targets);
        requests += attempt.result.requests;
        if (!attempt.result.ok) {
            lastError = source.label + ": " + attempt.result.error;
            log::Registry::storage()->warn("[PriceCatalog] Price catalog source {} failed: {}", source.base_url,
                                           attempt.result.error);
            continue;
        }

        writeCache(attempt.artifacts);
        attempt.result.requests = requests;
        std::scoped_lock lock(mutex_);
        hydrated_ = true;
        catalog_ = attempt.result.catalog;
        lastError_.clear();
        std::erase_if(wanted_, [&](const auto& kv) { return catalog_.has(kv.second) || !catalog_.lists(kv.second); });
        return std::move(attempt.result);
    }

    failure.error = lastError.empty() ? "no price catalog source" : lastError;
    failure.requests = requests;
    std::scoped_lock lock(mutex_);
    lastError_ = failure.error;
    return failure;
}

PriceCatalogStore::SourceResult PriceCatalogStore::refreshFromSource(
    const ArtifactSource& source,
    const std::vector<PriceProfileTarget>& targets) const {
    SourceResult out;
    auto& result = out.result;
    result.source = source.label;

    // One artifact and its detached signature, verified. false with result.error set otherwise.
    const auto fetchVerified = [&](const std::string& path, Artifact& artifact) {
        const auto reply = transport_->get(pcsJoinUrl(source.base_url, path), config_.timeout_ms);
        ++result.requests;
        if (!reply.ok()) {
            result.error = path + " fetch failed: " + pcsReplyError(reply);
            return false;
        }
        const auto sig = transport_->get(pcsJoinUrl(source.base_url, path + ".sig"), config_.timeout_ms);
        ++result.requests;
        if (!sig.ok()) {
            result.error = path + " signature unavailable: " + pcsReplyError(sig);
            return false;
        }
        std::string error;
        if (!verifyPriceArtifact(trust_, reply.body, sig.body, error)) {
            result.error = path + " signature verification failed: " + error;
            return false;
        }
        artifact = {.path = path, .payload = reply.body, .signature = sig.body};
        return true;
    };

    Artifact manifestArtifact;
    if (!fetchVerified("manifest.json", manifestArtifact)) return out;

    PcsManifest manifest;
    try {
        manifest = pcsParseManifest(manifestArtifact.payload);
    } catch (const std::exception& e) {
        result.error = e.what();
        return out;
    }

    for (const auto& target : targets) {
        const auto entry = manifest.entries.find(target.profileId());
        if (entry == manifest.entries.end()) continue;  // not published: lookups say so
        Artifact artifact;
        if (!fetchVerified(entry->second.href, artifact)) return out;
        try {
            manifest.catalog.put(pcsParseProfile(entry->first, entry->second, artifact.payload));
        } catch (const std::exception& e) {
            result.error = e.what();
            return out;
        }
        out.artifacts.push_back(std::move(artifact));
    }
    out.artifacts.push_back(std::move(manifestArtifact));

    manifest.catalog.source = source.label;
    result.catalog = std::move(manifest.catalog);
    result.ok = true;
    return out;
}

PriceTime PriceCatalogStore::refreshDueAt(const std::vector<PriceProfileTarget>& targets,
                                          const std::chrono::seconds interval,
                                          const std::chrono::seconds expiryMargin) {
    constexpr auto kDueNow = PriceTime::min();
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    const auto published = parsePriceCatalogTime(catalog_.generated_at);
    if (catalog_.listed.empty() || !published) return kDueNow;

    auto due = *published + interval;
    for (const auto& target : targets) {
        const auto profile = catalog_.lookup(target);
        if (!profile) {
            if (catalog_.lists(target)) return kDueNow;
            continue;
        }
        const auto expires = parsePriceCatalogTime(profile->expires_at);
        if (!expires) return kDueNow;
        due = std::min(due, *expires - expiryMargin);
    }
    return due;
}

std::vector<PriceProfileTarget> PriceCatalogStore::wantedTargets() const {
    std::scoped_lock lock(mutex_);
    std::vector<PriceProfileTarget> out;
    for (const auto& [_, t] : wanted_) out.push_back(t);
    return out;
}

bool PriceCatalogStore::takeRefreshRequest() {
    std::scoped_lock lock(mutex_);
    return std::exchange(refreshRequested_, false);
}

void PriceCatalogStore::setWakeHook(std::function<void()> hook) {
    std::scoped_lock lock(mutex_);
    wake_ = std::move(hook);
}

std::string PriceCatalogStore::catalogGeneratedAt() {
    std::scoped_lock lock(mutex_);
    hydrateLocked();
    return catalog_.generated_at;
}

std::vector<PriceCatalogStore::ArtifactSource> PriceCatalogStore::artifactSources() const {
    std::vector<ArtifactSource> sources;
    sources.push_back({.base_url = pcsPrimaryArtifactBaseUrl(config_), .label = kCatalogSourceApi});
    for (const auto& fallback : config_.fallback_artifact_base_urls) {
        if (fallback.empty()) continue;
        sources.push_back({.base_url = pcsTrimTrailingSlash(fallback), .label = kCatalogSourceFallback});
    }
    return sources;
}

std::filesystem::path PriceCatalogStore::cachePath(const std::string& artifactPath) const {
    return cacheRoot_ / artifactPath;  // manifest hrefs are checked by pcsArtifactPathAllowed before they get here
}

// Each file is replaced atomically, the manifest last; profiles no longer in the catalog are removed. A crash part way
// leaves a manifest whose profiles don't all match it: those fail their hash check on the next start and are fetched
// again, nothing unverified is ever loaded.
void PriceCatalogStore::writeCache(const std::vector<Artifact>& artifacts) const {
    std::set<std::filesystem::path> kept;
    try {
        for (const auto& artifact : artifacts) {
            const auto path = cachePath(artifact.path);
            std::filesystem::create_directories(path.parent_path());
            vh::fs::ops::writeFileAtomic(path.string() + ".sig", pcsBytes(artifact.signature));
            vh::fs::ops::writeFileAtomic(path, pcsBytes(artifact.payload));
            kept.insert(path);
            kept.insert(path.string() + ".sig");
        }
    } catch (const std::exception& e) {
        log::Registry::storage()->warn("[PriceCatalog] Could not cache the price catalog under {}: {}",
                                       cacheRoot_.string(), e.what());
        return;
    }

    std::error_code ec;
    const auto profilesDir = cacheRoot_ / "profiles";
    if (!std::filesystem::exists(profilesDir, ec)) return;
    std::vector<std::filesystem::path> stale;
    for (auto it = std::filesystem::recursive_directory_iterator(profilesDir, ec);
         !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec))
        if (it->is_regular_file(ec) && !kept.contains(it->path())) stale.push_back(it->path());
    for (const auto& path : stale) std::filesystem::remove(path, ec);
}

std::shared_ptr<PriceCatalogStore> sharedPriceCatalog() {
    static std::mutex mutex;
    static std::shared_ptr<PriceCatalogStore> store;
    const auto config = config::Registry::get().pricing.storage_rates_api;
    std::scoped_lock lock(mutex);
    if (!store || store->config() != config) store = std::make_shared<PriceCatalogStore>(config);
    return store;
}

} // namespace vh::storage::s3::pricing
