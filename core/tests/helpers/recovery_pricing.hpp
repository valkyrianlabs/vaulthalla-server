#pragma once

// The signed price catalog under core/test-assets/pricing/catalog: the manifest, every profile and their detached
// Ed25519 signatures exactly as the C++ price bot publishes them (its tests/goldens/artifacts, current format: per-profile
// expires_at and provenance.latest_attempt, no full_catalog or schemas), signed with the price bot's TEST-ONLY key,
// whose public half is public-key.pem. Loaded through the real PriceCatalogStore as a self-hosted source's cache:
// signatures verified, nothing fetched, at a fixed time inside the catalog's validity. Shared by the pricing and
// recovery suites.

#include "config/Config.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>

#include <unistd.h>

namespace vh::test_support::recovery_pricing {

inline std::filesystem::path fixtureDir() { return std::filesystem::path(VH_TEST_ASSETS_DIR) / "pricing" / "catalog"; }

// The fixture's publication (generated_at) and expiry (expires_at, 72 h later).
inline storage::s3::pricing::PriceTime publishedAt() { return *storage::s3::pricing::parsePriceCatalogTime("2026-12-09T12:30:00Z"); }
inline storage::s3::pricing::PriceTime expiresAt() { return *storage::s3::pricing::parsePriceCatalogTime("2026-12-12T12:30:00Z"); }
// A fixed "now" half a day after publication: current, not due for a refresh.
inline storage::s3::pricing::PriceTime validNow() { return publishedAt() + std::chrono::hours(12); }

// A fresh copy of the artifacts in a private directory.
inline std::filesystem::path copyFixture() {
    static std::atomic<unsigned> n{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("vh-recovery-pricing-" + std::to_string(::getpid()) + "-" + std::to_string(n.fetch_add(1)));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::filesystem::copy(fixtureDir(), dir, std::filesystem::copy_options::recursive);
    return dir;
}

// The fixture as a cache trusted through its configured key (pricing.storage_rates_api.signature_public_key_path), at
// `now`. Fetching is off: no transport, nothing leaves the process.
inline std::shared_ptr<storage::s3::pricing::PriceCatalogStore> catalogStoreAt(const std::filesystem::path& dir,
                                                                              const storage::s3::pricing::PriceTime now) {
    config::StorageRatesApiConfig cfg;
    cfg.fetch_enabled = false;
    cfg.signature_public_key_path = dir / "public-key.pem";
    return std::make_shared<storage::s3::pricing::PriceCatalogStore>(cfg, storage::s3::pricing::PriceCatalogStoreDeps{
        .transport = nullptr,
        .cache_root = dir,
        .clock = [now] { return now; },
        .trust = storage::s3::pricing::priceCatalogTrustFor(cfg)});
}

inline std::shared_ptr<storage::s3::pricing::PriceCatalogStore> catalogStore() {
    return catalogStoreAt(copyFixture(), validNow());
}

// A store with no catalog at all (every lookup fails: unpriced).
inline std::shared_ptr<storage::s3::pricing::PriceCatalogStore> emptyCatalogStore() {
    static std::atomic<unsigned> n{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("vh-recovery-pricing-empty-" + std::to_string(::getpid()) + "-" + std::to_string(n.fetch_add(1)));
    std::filesystem::create_directories(dir);
    config::StorageRatesApiConfig cfg;
    cfg.fetch_enabled = false;
    return std::make_shared<storage::s3::pricing::PriceCatalogStore>(cfg, storage::s3::pricing::PriceCatalogStoreDeps{
        .transport = nullptr, .cache_root = dir, .clock = {}, .trust = {}});
}

}
