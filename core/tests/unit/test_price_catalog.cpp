// The hosted price catalog (#547 phase 4): the current artifact format (the C++ price bot's goldens, signed with its
// TEST-ONLY key), strict Ed25519 verification under pinned or configured keys with no trust on first use, expiry
// (expired = STALE, with the reason), a provider whose latest check failed, fetching only for this node's upstreams,
// the off switch, and the refresh schedule with capped backoff. An injected clock and a fake transport serving the
// fixture: no sockets, no sleeps, no threads.

#include "../helpers/price_signing.hpp"
#include "../helpers/recovery_pricing.hpp"

#include "storage/s3/pricing/PriceCatalogRefresher.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "sync/model/Action.hpp"
#include "vault/model/APIKey.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace vh::test_price_catalog {

namespace pricing = storage::s3::pricing;
namespace fixture = test_support::recovery_pricing;
using namespace std::chrono_literals;

constexpr const char* kBase = "https://rates.test";
constexpr const char* kArtifacts = "https://rates.test/v1/artifacts/";

std::string readFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

// Serves the fixture directory under kArtifacts; `overrides` replace a file's bytes (tampering), `missing` 404s.
class FixtureTransport final : public pricing::HttpTransport {
public:
    std::vector<std::string> urls;
    std::map<std::string, std::string> overrides;  // artifact path -> body
    std::vector<std::string> missing;              // artifact paths answered 404
    bool down{false};

    pricing::HttpReply get(const std::string& url, std::uint32_t) override {
        urls.push_back(url);
        if (down) return {.status = 0, .body = "", .error = "Could not resolve host"};
        if (!url.starts_with(kArtifacts)) return {.status = 404, .body = "", .error = ""};
        const auto path = url.substr(std::string(kArtifacts).size());
        if (std::ranges::find(missing, path) != missing.end()) return {.status = 404, .body = "", .error = ""};
        if (const auto it = overrides.find(path); it != overrides.end()) return {.status = 200, .body = it->second, .error = ""};
        const auto file = fixture::fixtureDir() / path;
        if (!std::filesystem::exists(file)) return {.status = 404, .body = "", .error = ""};
        return {.status = 200, .body = readFile(file), .error = ""};
    }
};

std::filesystem::path freshDir(const std::string& tag) {
    static std::atomic<unsigned> n{0};
    const auto dir = std::filesystem::temp_directory_path() /
                     ("vh-price-catalog-" + tag + "-" + std::to_string(::getpid()) + "-" + std::to_string(n.fetch_add(1)));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

pricing::PriceCatalogTrust testKeyTrust() {
    return pricing::priceCatalogTrustFromPem({readFile(fixture::fixtureDir() / "public-key.pem")}, "pinned key");
}

// A freshly generated Ed25519 public key (PEM): not the key the fixture is signed with.
std::string otherKeyPem() { return test_support::price_signing::TestSigner{}.publicPem(); }

struct Harness {
    std::shared_ptr<FixtureTransport> transport = std::make_shared<FixtureTransport>();
    std::shared_ptr<pricing::PriceTime> now = std::make_shared<pricing::PriceTime>(fixture::validNow());
    std::filesystem::path cache = freshDir("cache");
    config::StorageRatesApiConfig cfg = [] {
        config::StorageRatesApiConfig c;
        c.base_url = kBase;
        return c;
    }();

    std::shared_ptr<pricing::PriceCatalogStore> store(pricing::PriceCatalogTrust trust = testKeyTrust()) {
        return std::make_shared<pricing::PriceCatalogStore>(cfg, pricing::PriceCatalogStoreDeps{
            .transport = transport, .cache_root = cache, .clock = [n = now] { return *n; }, .trust = std::move(trust)});
    }
};

const pricing::PriceProfileTarget kB2{.provider = "backblaze-b2", .region = "global", .storage_class = "standard"};
const pricing::PriceProfileTarget kR2{.provider = "cloudflare-r2", .region = "global", .storage_class = "standard"};

std::shared_ptr<vault::model::APIKey> keyFor(const vault::model::S3Provider provider, std::string region) {
    return std::make_shared<vault::model::APIKey>(1, "pricing", provider, "ABCDEFGHIJKLMNOPQRST",
                                                  "ABCDEFGHIJKLMNOPQRSTABCDEFGHIJKLMNOPQRST", std::move(region),
                                                  "https://s3.example.com");
}

pricing::PriceSubject b2Upstream() {
    return {.profile = storage::s3::provider::resolve(vault::model::S3Provider::BackblazeB2),
            .key = keyFor(vault::model::S3Provider::BackblazeB2, "us-west-004"),
            .tier = std::nullopt};
}

// ---- format and verification ---------------------------------------------------------------------------------------

TEST(PriceCatalog, CurrentFormatGoldensVerifyUnderTheTestKey) {
    Harness h;
    auto store = h.store();
    const auto result = store->refresh({kB2, kR2});
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.requests, 6u) << "manifest and two profiles, each with its signature";
    EXPECT_EQ(result.catalog.generated_at, "2026-12-09T12:30:00Z");
    EXPECT_EQ(result.catalog.listed.size(), 22u);
    EXPECT_EQ(result.catalog.size(), 2u);

    const auto b2 = store->getProfile(kB2);
    ASSERT_TRUE(b2.ok) << b2.error;
    EXPECT_TRUE(b2.signature_verified);
    EXPECT_FALSE(b2.stale);
    EXPECT_EQ(b2.source, "api");
    EXPECT_EQ(b2.profile.expires_at, "2026-12-12T12:30:00Z");
    EXPECT_EQ(b2.age_seconds, 12 * 3600);
    EXPECT_TRUE(b2.notes.empty());
}

TEST(PriceCatalog, ATamperedProfileIsRejected) {
    Harness h;
    const auto href = "profiles/backblaze-b2/global/standard.json";
    auto body = readFile(fixture::fixtureDir() / href);
    body.replace(body.find("0.00695"), 7, "0.00001");
    h.transport->overrides[href] = body;
    auto store = h.store();
    const auto result = store->refresh({kB2});
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("signature verification failed"), std::string::npos) << result.error;
    EXPECT_FALSE(store->getProfile(kB2).ok) << "nothing unverified is used";
}

TEST(PriceCatalog, ATamperedManifestIsRejected) {
    Harness h;
    auto body = readFile(fixture::fixtureDir() / "manifest.json");
    body.replace(body.find("2026-12-12T12:30:00Z"), 20, "2027-12-12T12:30:00Z");
    h.transport->overrides["manifest.json"] = body;
    auto store = h.store();
    const auto result = store->refresh({kB2});
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("manifest.json signature verification failed"), std::string::npos) << result.error;
    EXPECT_EQ(result.requests, 2u) << "no profile is fetched under an unverified manifest";
}

TEST(PriceCatalog, AMissingSignatureIsRejected) {
    Harness h;
    h.transport->missing = {"profiles/backblaze-b2/global/standard.json.sig"};
    auto store = h.store();
    const auto result = store->refresh({kB2});
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("signature unavailable"), std::string::npos) << result.error;

    Harness m;
    m.transport->missing = {"manifest.json.sig"};
    EXPECT_FALSE(m.store()->refresh({kB2}).ok);
}

TEST(PriceCatalog, ASignatureByAnotherKeyIsRejected) {
    Harness h;
    auto store = h.store(pricing::priceCatalogTrustFromPem({otherKeyPem()}, "pinned key"));
    const auto result = store->refresh({kB2});
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("no pinned key verifies the signature"), std::string::npos) << result.error;

    // Nor is a disk cache signed by another key: the same fixture on disk, trusted through a different key.
    const auto cached = fixture::copyFixture();
    config::StorageRatesApiConfig cfg;
    cfg.fetch_enabled = false;
    pricing::PriceCatalogStore other(cfg, {.transport = nullptr, .cache_root = cached, .clock = {},
                                           .trust = pricing::priceCatalogTrustFromPem({otherKeyPem()}, "pinned key")});
    EXPECT_FALSE(other.getProfile(kB2).ok);
}

// ---- pinned keys ---------------------------------------------------------------------------------------------------

TEST(PriceCatalog, AnEmptyPinnedSetFailsClosed) {
    config::StorageRatesApiConfig cfg;  // the hosted source, no configured key
    const auto trust = pricing::priceCatalogTrustFor(cfg, {});
    EXPECT_FALSE(trust.usable());
    EXPECT_NE(trust.error.find("pins no price catalog signing key"), std::string::npos) << trust.error;

    Harness h;
    auto store = h.store(trust);
    const auto result = store->refresh({kB2});
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.requests, 0u) << "nothing that could not be verified is fetched";
    EXPECT_TRUE(h.transport->urls.empty());
    const auto lookup = store->getProfile(kB2);
    EXPECT_FALSE(lookup.ok);
    EXPECT_NE(lookup.error.find("pins no price catalog signing key"), std::string::npos) << lookup.error;
    EXPECT_TRUE(store->wantedTargets().empty());
}

TEST(PriceCatalog, AConfiguredKeyReplacesThePinnedSet) {
    config::StorageRatesApiConfig cfg;
    cfg.signature_public_key_path = fixture::fixtureDir() / "public-key.pem";
    const std::vector<std::string_view> pinned{"MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
    const auto trust = pricing::priceCatalogTrustFor(cfg, pinned);
    ASSERT_TRUE(trust.usable());
    ASSERT_EQ(trust.keys_pem.size(), 1u);
    EXPECT_EQ(trust.keys_pem.front(), readFile(*cfg.signature_public_key_path));
    EXPECT_EQ(trust.origin, "configured key " + cfg.signature_public_key_path->string());

    cfg.signature_public_key_path = "/nonexistent/price-key.pem";
    const auto unreadable = pricing::priceCatalogTrustFor(cfg, pinned);
    EXPECT_FALSE(unreadable.usable()) << "an unreadable configured key never falls back to the pinned set";

    cfg.signature_public_key_path.reset();
    const auto hosted = pricing::priceCatalogTrustFor(cfg, pinned);
    ASSERT_EQ(hosted.keys_pem.size(), 1u);
    EXPECT_TRUE(hosted.keys_pem.front().starts_with("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA"));
}

// Fails until the hosted catalog's production key is added to core/src/storage/s3/pricing/PinnedKeys.cpp.
TEST(PriceCatalogPinnedKeys, TheShippedSetIsNotEmpty) {
    EXPECT_FALSE(pricing::pinnedPriceCatalogKeys().empty())
        << "no hosted price catalog key is pinned: every node would refuse the hosted catalog";
}

// A manifest the hosted price bot published on 2026-12-08, as served: the pinned set must verify it, so a typo in a
// pinned key (or dropping the key production signs with) fails here and not on every node.
TEST(PriceCatalogPinnedKeys, TheShippedSetVerifiesWhatTheHostedBotPublished) {
    const auto sample = std::filesystem::path(VH_TEST_ASSETS_DIR) / "pricing" / "hosted-sample";
    const auto manifest = readFile(sample / "manifest.json");
    const auto signature = readFile(sample / "manifest.json.sig");
    ASSERT_FALSE(manifest.empty());
    ASSERT_FALSE(signature.empty());

    const auto trust = pricing::priceCatalogTrustFor(config::StorageRatesApiConfig{}, pricing::pinnedPriceCatalogKeys());
    std::string error;
    EXPECT_TRUE(pricing::verifyPriceArtifact(trust, manifest, signature, error)) << error;

    auto tampered = manifest;
    tampered.back() = tampered.back() == '}' ? ' ' : '}';
    EXPECT_FALSE(pricing::verifyPriceArtifact(trust, tampered, signature, error));
}

// ---- expiry and provenance -----------------------------------------------------------------------------------------

TEST(PriceCatalog, AnExpiredCatalogIsStaleWithTheReason) {
    auto store = fixture::catalogStoreAt(fixture::copyFixture(), fixture::expiresAt() + 1h);
    const auto lookup = store->getProfile(kB2);
    ASSERT_TRUE(lookup.ok) << lookup.error;
    EXPECT_TRUE(lookup.stale);
    EXPECT_EQ(lookup.stale_reason, "the price catalog expired at 2026-12-12T12:30:00Z");

    sync::model::S3CostEstimate planned;
    planned.planned_body_download_bytes = 5'000'000'000ull;
    const auto report = pricing::estimatePlannedS3Sync(b2Upstream(), planned, {}, store.get());
    ASSERT_TRUE(report.available) << report.unavailable_reason;
    EXPECT_TRUE(report.stale);
    EXPECT_EQ(report.estimated_cost, "0.05000000") << "figures are still given";
    ASSERT_FALSE(report.unknowns.empty());
    EXPECT_EQ(report.unknowns.front(),
              "priced from a stale price catalog: the price catalog expired at 2026-12-12T12:30:00Z (published 73 "
              "hours ago); current provider prices may differ");
    EXPECT_NE(pricing::formatPriceEstimateForDryRun(report).find("STALE"), std::string::npos);

    // Exactly at expiry it is no longer current; just before, it is.
    EXPECT_TRUE(fixture::catalogStoreAt(fixture::copyFixture(), fixture::expiresAt())->getProfile(kB2).stale);
    EXPECT_FALSE(fixture::catalogStoreAt(fixture::copyFixture(), fixture::expiresAt() - 1s)->getProfile(kB2).stale);
}

TEST(PriceCatalog, AProviderWhoseLatestCheckFailedSaysSinceWhen) {
    auto store = fixture::catalogStore();
    const auto r2 = store->getProfile(kR2);
    ASSERT_TRUE(r2.ok) << r2.error;
    EXPECT_FALSE(r2.stale) << "still inside the catalog's validity";
    ASSERT_EQ(r2.notes.size(), 1u);
    EXPECT_EQ(r2.notes.front(), "cloudflare-r2 prices last confirmed 2026-12-07T12:00:00Z: the price bot has failed to "
                                "check them since 2026-12-08T12:00:00Z");
    EXPECT_TRUE(store->getProfile(kB2).notes.empty());

    sync::model::S3CostEstimate planned;
    planned.put_requests = 10;
    const auto report = pricing::estimatePlannedS3Sync(
        {.profile = storage::s3::provider::resolve(vault::model::S3Provider::CloudflareR2),
         .key = keyFor(vault::model::S3Provider::CloudflareR2, "auto"),
         .tier = std::nullopt},
        planned, {}, store.get());
    ASSERT_TRUE(report.available) << report.unavailable_reason;
    EXPECT_NE(std::ranges::find(report.unknowns, r2.notes.front()), report.unknowns.end());
}

TEST(PriceCatalog, ReadsOnlyUtcCatalogTimes) {
    EXPECT_FALSE(pricing::parsePriceCatalogTime("2026-12-12T12:30:00").has_value());
    EXPECT_FALSE(pricing::parsePriceCatalogTime("").has_value());
    EXPECT_FALSE(pricing::parsePriceCatalogTime("2026-13-12T12:30:00Z").has_value());
    EXPECT_EQ(pricing::parsePriceCatalogTime("2026-12-12T12:30:00Z"), fixture::expiresAt());
}

// ---- what is fetched, and when -------------------------------------------------------------------------------------

TEST(PriceCatalog, ANodeWithNoUpstreamMakesNoRequest) {
    EXPECT_TRUE(pricing::upstreamPriceTargets({}).empty());
    const std::vector<pricing::PriceSubject> generic{
        {.profile = storage::s3::provider::resolve(vault::model::S3Provider::Other),
         .key = keyFor(vault::model::S3Provider::Other, "us-east-1"), .tier = std::nullopt}};
    EXPECT_TRUE(pricing::upstreamPriceTargets(generic).empty()) << "a provider the catalog doesn't price asks nothing";

    Harness h;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    for (int i = 0; i < 3; ++i) {
        const auto tick = refresher.tick(*store, {}, *h.now);
        EXPECT_FALSE(tick.fetched);
        *h.now += 1h;
    }
    EXPECT_TRUE(h.transport->urls.empty());
}

TEST(PriceCatalog, OneB2UpstreamFetchesTheManifestAndOnlyItsProfile) {
    const std::vector<pricing::PriceSubject> upstreams{b2Upstream(), b2Upstream()};
    const auto targets = pricing::upstreamPriceTargets(upstreams);
    ASSERT_EQ(targets.size(), 1u);
    EXPECT_EQ(targets.front().profileId(), "backblaze-b2/global/standard");

    Harness h;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    const auto tick = refresher.tick(*store, targets, *h.now);
    ASSERT_TRUE(tick.fetched);
    ASSERT_TRUE(tick.ok) << tick.error;
    EXPECT_EQ(h.transport->urls, (std::vector<std::string>{
        "https://rates.test/v1/artifacts/manifest.json",
        "https://rates.test/v1/artifacts/manifest.json.sig",
        "https://rates.test/v1/artifacts/profiles/backblaze-b2/global/standard.json",
        "https://rates.test/v1/artifacts/profiles/backblaze-b2/global/standard.json.sig"}));
    EXPECT_FALSE(store->getProfile(kR2).ok) << "no other provider's profile was fetched";

    // The disk cache holds what was fetched, and a restarted node loads it verified, without a request.
    config::StorageRatesApiConfig offline = h.cfg;
    offline.fetch_enabled = false;
    pricing::PriceCatalogStore restarted(offline, {.transport = nullptr, .cache_root = h.cache,
                                                   .clock = [n = h.now] { return *n; }, .trust = testKeyTrust()});
    const auto cached = restarted.getProfile(kB2);
    ASSERT_TRUE(cached.ok) << cached.error;
    EXPECT_EQ(cached.source, "disk-cache");
    EXPECT_FALSE(std::filesystem::exists(h.cache / "profiles/cloudflare-r2"));
}

TEST(PriceCatalog, ALookupNeverFetchesButWakesTheRefresher) {
    Harness h;
    auto store = h.store();
    int woken = 0;
    store->setWakeHook([&] { ++woken; });
    const auto miss = store->getProfile(kR2);
    EXPECT_FALSE(miss.ok);
    EXPECT_NE(miss.error.find("being fetched in the background"), std::string::npos) << miss.error;
    EXPECT_TRUE(h.transport->urls.empty()) << "a lookup never waits on the network";
    EXPECT_EQ(woken, 1);
    ASSERT_EQ(store->wantedTargets().size(), 1u);

    // The next pass fetches what the lookup asked for, though no upstream names it.
    pricing::PriceCatalogRefresher refresher;
    const auto tick = refresher.tick(*store, {}, *h.now);
    ASSERT_TRUE(tick.fetched && tick.ok) << tick.error;
    EXPECT_TRUE(store->getProfile(kR2).ok);
    EXPECT_TRUE(store->wantedTargets().empty());

    // refreshSoon (vh vault sync dry-run --refresh-pricing) asks for a fetch and answers from the cache.
    EXPECT_TRUE(store->getProfile(kR2, /*refreshSoon=*/true).ok);
    EXPECT_EQ(woken, 2);
    const auto forced = refresher.tick(*store, {kR2}, *h.now);
    EXPECT_TRUE(forced.fetched) << "asked for, though not due";
}

TEST(PriceCatalog, TheOffSwitchMakesNoRequest) {
    Harness h;
    h.cfg.fetch_enabled = false;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    const auto tick = refresher.tick(*store, {kB2}, *h.now);
    EXPECT_FALSE(tick.fetched);
    const auto direct = store->refresh({kB2});
    EXPECT_FALSE(direct.ok);
    EXPECT_EQ(direct.requests, 0u);
    const auto lookup = store->getProfile(kB2, /*refreshSoon=*/true);
    EXPECT_NE(lookup.error.find("pricing.storage_rates_api.fetch_enabled"), std::string::npos) << lookup.error;
    EXPECT_FALSE(refresher.tick(*store, {kB2}, *h.now).fetched);
    EXPECT_TRUE(h.transport->urls.empty());
}

TEST(PriceCatalog, RefreshFollowsAgeAndExpiryAndBacksOffOnFailure) {
    Harness h;
    auto store = h.store();
    const pricing::PriceRefreshPolicy policy;  // 24 h interval, 12 h expiry margin, 5 min doubling to 6 h
    pricing::PriceCatalogRefresher refresher(policy);
    const auto published = fixture::publishedAt();

    // First pass: no catalog, fetched at once. Next due when the catalog turns 24 h old (before expiry - 12 h).
    auto tick = refresher.tick(*store, {kB2}, *h.now);
    ASSERT_TRUE(tick.fetched && tick.ok) << tick.error;
    EXPECT_EQ(tick.next, std::min(*h.now + policy.idle_poll, published + 24h));
    EXPECT_EQ(store->refreshDueAt({kB2}, policy.interval, policy.expiry_margin), published + 24h);

    // Not due: no request, however often it is asked.
    h.transport->urls.clear();
    *h.now = published + 23h;
    EXPECT_FALSE(refresher.tick(*store, {kB2}, *h.now).fetched);
    EXPECT_TRUE(h.transport->urls.empty());

    // Due, but the source has not republished: the same catalog comes back, so it backs off 5, 10, 20 min ...
    *h.now = published + 24h;
    tick = refresher.tick(*store, {kB2}, *h.now);
    EXPECT_TRUE(tick.fetched && tick.ok);
    EXPECT_EQ(tick.next, *h.now + 5min);
    *h.now += 4min;
    EXPECT_FALSE(refresher.tick(*store, {kB2}, *h.now).fetched);
    *h.now += 1min;
    tick = refresher.tick(*store, {kB2}, *h.now);
    EXPECT_TRUE(tick.fetched);
    EXPECT_EQ(tick.next, *h.now + 10min);

    // The source goes down: every attempt fails, the last good catalog keeps answering (current until it expires,
    // then STALE), and the retries double up to the 6 h cap. Between attempts the refresher only looks again.
    h.transport->down = true;
    std::vector<std::chrono::minutes> gaps;
    auto lastAttempt = *h.now;
    for (int passes = 0; gaps.size() < 8 && passes < 500; ++passes) {
        *h.now = tick.next;
        tick = refresher.tick(*store, {kB2}, *h.now);
        if (!tick.fetched) continue;
        EXPECT_FALSE(tick.ok);
        gaps.push_back(std::chrono::duration_cast<std::chrono::minutes>(*h.now - lastAttempt));
        lastAttempt = *h.now;
    }
    EXPECT_EQ(gaps, (std::vector<std::chrono::minutes>{10min, 20min, 40min, 80min, 160min, 320min, 360min, 360min}));
    // Still down past the catalog's expiry: the last good catalog keeps answering, now STALE.
    *h.now = fixture::expiresAt() + 1h;
    const auto during = store->getProfile(kB2);
    ASSERT_TRUE(during.ok) << "the last good catalog is kept";
    EXPECT_TRUE(during.stale);
    EXPECT_EQ(during.stale_reason, "the price catalog expired at 2026-12-12T12:30:00Z");

    // Back up with the same catalog: still due (expired), so it keeps backing off rather than looping.
    h.transport->down = false;
    tick = refresher.tick(*store, {kB2}, *h.now);
    EXPECT_TRUE(tick.fetched && tick.ok) << tick.error;
    EXPECT_FALSE(refresher.tick(*store, {kB2}, *h.now + 1min).fetched);
}

TEST(PriceCatalog, RefreshIsDueNearExpiryEvenWhenRecent) {
    Harness h;
    auto store = h.store();
    ASSERT_TRUE(store->refresh({kB2}).ok);
    // A policy whose interval is longer than the catalog's validity: the expiry margin decides.
    const auto due = store->refreshDueAt({kB2}, std::chrono::hours(100), std::chrono::hours(12));
    EXPECT_EQ(due, fixture::expiresAt() - 12h);
    // A needed profile the manifest lists but the cache lacks is due at once.
    EXPECT_EQ(store->refreshDueAt({kB2, kR2}, std::chrono::hours(24), std::chrono::hours(12)), pricing::PriceTime::min());
    // One the manifest doesn't list never makes it due.
    const pricing::PriceProfileTarget unknown{.provider = "nowhere", .region = "global", .storage_class = "standard"};
    EXPECT_EQ(store->refreshDueAt({kB2, unknown}, std::chrono::hours(100), std::chrono::hours(12)), fixture::expiresAt() - 12h);
    EXPECT_NE(store->getProfile(unknown).error.find("not found in catalog"), std::string::npos);
}

TEST(PriceCatalog, AFailedSourceFallsBackToAMirrorUnderTheSameKeys) {
    Harness h;
    h.cfg.base_url = "https://primary.test";
    h.cfg.fallback_artifact_base_urls = {"https://rates.test/v1/artifacts"};
    auto store = h.store();
    const auto result = store->refresh({kB2});
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.source, "fallback");
    EXPECT_EQ(h.transport->urls.front(), "https://primary.test/v1/artifacts/manifest.json");
    EXPECT_EQ(result.requests, 5u);
}

}  // namespace vh::test_price_catalog
