#pragma once

// The signed price catalog under core/test-assets/pricing/catalog: the manifest, every profile and their detached
// Ed25519 signatures exactly as the C++ price bot publishes them (its tests/goldens/artifacts, current format: per-profile
// expires_at and provenance.latest_attempt, no full_catalog or schemas), signed with the price bot's TEST-ONLY key,
// whose public half is public-key.pem; catalog.bundle.json is the same files as one bundle (make_bundle.py). Loaded
// through the real PriceCatalogStore as an independent publisher's cached catalog under Full Sovereignty: signatures
// verified, nothing fetched, at a fixed time inside the catalog's validity. Shared by the pricing and recovery suites.

#include "config/Config.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include <unistd.h>

namespace vh::test_support::recovery_pricing {

inline std::filesystem::path fixtureDir() { return std::filesystem::path(VH_TEST_ASSETS_DIR) / "pricing" / "catalog"; }

// The fixture's publication (generated_at) and expiry (expires_at, 72 h later).
inline storage::s3::pricing::PriceTime publishedAt() { return *storage::s3::pricing::parsePriceCatalogTime("2026-12-09T12:30:00Z"); }
inline storage::s3::pricing::PriceTime expiresAt() { return *storage::s3::pricing::parsePriceCatalogTime("2026-12-12T12:30:00Z"); }
// A fixed "now" half a day after publication: current, not due for a refresh.
inline storage::s3::pricing::PriceTime validNow() { return publishedAt() + std::chrono::hours(12); }

// The fixture's files exactly (the manifest, every profile and their signatures; not the public key).
inline storage::s3::pricing::PriceCatalogFiles fixtureFiles() {
    storage::s3::pricing::PriceCatalogFiles files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(fixtureDir())) {
        if (!entry.is_regular_file()) continue;
        const auto rel = std::filesystem::relative(entry.path(), fixtureDir()).generic_string();
        if (rel == "public-key.pem") continue;
        std::ifstream in(entry.path(), std::ios::binary);
        std::ostringstream bytes;
        bytes << in.rdbuf();
        files.emplace(rel, bytes.str());
    }
    return files;
}

inline std::string fixturePublicKeyPem() {
    std::ifstream in(fixtureDir() / "public-key.pem", std::ios::binary);
    std::ostringstream pem;
    pem << in.rdbuf();
    return pem.str();
}

// The fixture's publisher id (the TEST-ONLY key's priceKeyId).
inline std::string fixturePublisherId() { return storage::s3::pricing::priceKeyId(fixturePublicKeyPem()); }

// A fresh cache root in a private directory holding the fixture as its publisher's cached catalog.
inline std::filesystem::path copyFixture() {
    static std::atomic<unsigned> n{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("vh-recovery-pricing-" + std::to_string(::getpid()) + "-" + std::to_string(n.fetch_add(1)));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    storage::s3::pricing::writePriceCatalogCache(dir, fixturePublisherId(), fixtureFiles());
    return dir;
}

// The path of one of the fixture's files inside a cache root copyFixture() made (to tamper with it).
inline std::filesystem::path cachedFixtureFile(const std::filesystem::path& dir, const std::string& rel) {
    std::ifstream in(dir / fixturePublisherId() / "current");
    std::string generation;
    std::getline(in, generation);
    return dir / fixturePublisherId() / generation / rel;
}

// Pricing under Full Sovereignty with the fixture's key as the configured (independent) publisher: the fixture is an
// authorized catalog. Nothing is fetched (no transport).
inline config::PricingConfig fixturePricingConfig() {
    config::PricingConfig cfg;
    cfg.source_policy = config::PricingSourcePolicy::Sovereign;
    cfg.storage_rates_api.signature_public_key_path = fixtureDir() / "public-key.pem";
    return cfg;
}

// The fixture as a cache, at `now`: verified on load, nothing leaves the process.
inline std::shared_ptr<storage::s3::pricing::PriceCatalogStore> catalogStoreAt(const std::filesystem::path& dir,
                                                                              const storage::s3::pricing::PriceTime now) {
    const auto cfg = fixturePricingConfig();
    return std::make_shared<storage::s3::pricing::PriceCatalogStore>(cfg, storage::s3::pricing::PriceCatalogStoreDeps{
        .transport = nullptr,
        .cache_root = dir,
        .clock = [now] { return now; },
        .hosted = {},
        .independent = storage::s3::pricing::configuredPriceCatalogTrust(cfg.storage_rates_api),
        .own = {},
        .managed_bot = {}});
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
    return std::make_shared<storage::s3::pricing::PriceCatalogStore>(fixturePricingConfig(),
        storage::s3::pricing::PriceCatalogStoreDeps{.transport = nullptr, .cache_root = dir, .clock = {}, .hosted = {},
                                                    .independent = {}, .own = {}, .managed_bot = {}});
}

}
