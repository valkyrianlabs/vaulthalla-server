// The price catalog under the pricing source policy (#547): one signed bundle per fetch (the same request for every
// node), strict Ed25519 verification of everything in it under pinned or configured keys with no trust on first use,
// authorization where a catalog is used (undecided: nothing; Full Sovereignty: never the hosted catalog; Cloud
// Fallback: either), rollback refused, the administrative switch, expiry (expired = STALE, with the reason), a provider
// whose latest check failed, selection among authorized catalogs, the health finding and the ws/CLI payloads. An
// injected clock and a fake transport serving the fixture: no sockets, no sleeps, no threads.

#include "../helpers/price_signing.hpp"
#include "../helpers/recovery_pricing.hpp"

#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "config/config_yaml.hpp"
#include "ops/Pricing.hpp"
#include "peer/Discovery.hpp"
#include "peer/PriceArtifact.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "storage/s3/pricing/PriceBudget.hpp"
#include "storage/s3/pricing/PriceCatalogBundle.hpp"
#include "storage/s3/pricing/PriceCatalogRefresher.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"
#include "storage/s3/pricing/PriceCatalogStore.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "sync/model/Action.hpp"
#include "vault/model/APIKey.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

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
using Policy = config::PricingSourcePolicy;

constexpr const char* kBase = "https://rates.test";
constexpr const char* kBundleUrl = "https://rates.test/v1/catalog.bundle.json";

std::string readFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

std::string fixtureBundle() { return readFile(fixture::fixtureDir().parent_path() / "catalog.bundle.json"); }

// Serves `bundle` at {kBase}/v1/catalog.bundle.json and nothing else; records every URL asked for.
class FixtureTransport final : public pricing::HttpTransport {
public:
    std::vector<std::string> urls;
    std::string bundle = fixtureBundle();
    bool down{false};

    pricing::HttpReply get(const std::string& url, std::uint32_t) override {
        urls.push_back(url);
        if (down) return {.status = 0, .body = "", .error = "Could not resolve host"};
        if (url != kBundleUrl) return {.status = 404, .body = "", .error = ""};
        return {.status = 200, .body = bundle, .error = ""};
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

pricing::PriceCatalogTrust testKeyTrust(const std::string& origin = "pinned key") {
    return pricing::priceCatalogTrustFromPem({fixture::fixturePublicKeyPem()}, origin);
}

// A freshly generated Ed25519 public key (PEM): not the key the fixture is signed with.
std::string otherKeyPem() { return test_support::price_signing::TestSigner{}.publicPem(); }

// The fixture's key plays the pinned (hosted) key; the policy defaults to Cloud Fallback.
struct Harness {
    std::shared_ptr<FixtureTransport> transport = std::make_shared<FixtureTransport>();
    std::shared_ptr<pricing::PriceTime> now = std::make_shared<pricing::PriceTime>(fixture::validNow());
    std::filesystem::path cache = freshDir("cache");
    config::PricingConfig cfg = [] {
        config::PricingConfig c;
        c.source_policy = Policy::SovereignWithCloudFallback;
        c.storage_rates_api.base_url = kBase;
        return c;
    }();
    pricing::PriceCatalogTrust hosted = testKeyTrust();
    pricing::PriceCatalogTrust independent;
    std::function<std::string(const std::string&)> peerKey;
    pricing::PriceCatalogTrust own;  // the node publisher key
    std::shared_ptr<pricing::ManagedPriceBotStatus> bot = std::make_shared<pricing::ManagedPriceBotStatus>();

    std::shared_ptr<pricing::PriceCatalogStore> store() {
        return std::make_shared<pricing::PriceCatalogStore>(cfg, pricing::PriceCatalogStoreDeps{
            .transport = transport, .cache_root = cache, .clock = [n = now] { return *n; }, .hosted = hosted,
            .independent = independent, .own = own, .managed_bot = [b = bot] { return *b; }, .peer_key = peerKey});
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

pricing::PriceSubject awsUpstream() {
    return {.profile = storage::s3::provider::resolve(vault::model::S3Provider::AWS),
            .key = keyFor(vault::model::S3Provider::AWS, "us-east-2"),
            .tier = std::nullopt};
}

// The fixture's files re-signed by `signer` with the manifest's generated_at / catalog_version replaced: a catalog of
// another publisher (or of the same one at another time) whose profiles still match the manifest.
pricing::PriceCatalogFiles resigned(const test_support::price_signing::TestSigner& signer,
                                    const std::string& generatedAt = "2026-12-09T12:30:00Z",
                                    const std::string& catalogVersion = "20261209T120000Z") {
    auto files = fixture::fixtureFiles();
    auto& manifest = files.at("manifest.json");
    const auto replace = [&](const std::string& from, const std::string& to) {
        const auto at = manifest.find(from);
        ASSERT_NE(at, std::string::npos) << from;
        manifest.replace(at, from.size(), to);
    };
    replace("\"generated_at\":\"2026-12-09T12:30:00Z\"", "\"generated_at\":\"" + generatedAt + "\"");
    replace("\"catalog_version\":\"20261209T120000Z\"", "\"catalog_version\":\"" + catalogVersion + "\"");
    for (auto& [path, bytes] : files)
        if (!path.ends_with(".sig")) files.at(path + ".sig") = signer.sign(bytes);
    return files;
}

// ---- format and verification ---------------------------------------------------------------------------------------

namespace discovery = vh::peer::discovery;

TEST(PeerDiscovery, LimitsDefaultToThreeAndRoundTripIndependently) {
    config::DiscoveryConfig limits;
    EXPECT_EQ(limits.max_hops, 3u);
    EXPECT_EQ(limits.price_max_hops, 3u);
    EXPECT_FALSE(limits.price_autodiscovery);
    EXPECT_EQ(limits.accept_max_hops, 3u);
    limits = YAML::Load("max_hops: 6\naccept_max_hops: 1\nprice_autodiscovery: true\nprice_max_hops: 2").as<config::DiscoveryConfig>();
    EXPECT_EQ(limits.max_hops, 6u);
    EXPECT_TRUE(limits.price_autodiscovery);
    EXPECT_EQ(limits.price_max_hops, 2u);
    EXPECT_EQ(limits.accept_max_hops, 1u);
    EXPECT_EQ(YAML::convert<config::DiscoveryConfig>::encode(limits).as<config::DiscoveryConfig>(), limits);
    EXPECT_EQ(nlohmann::json(limits).get<config::DiscoveryConfig>(), limits);
    nlohmann::json{{"max_hops", 0}}.get_to(limits);
    EXPECT_EQ(limits.max_hops, 0u);
    EXPECT_EQ(limits.accept_max_hops, 1u);
    for (const auto* invalid : {"-1", "17", "1.5", "true", "null", "4294967297"}) {
        EXPECT_THROW((void)YAML::Load(std::string("max_hops: ") + invalid).as<config::DiscoveryConfig>(), std::exception);
        const nlohmann::json bad{{"accept_max_hops", nlohmann::json::parse(invalid)}};
        EXPECT_THROW((void)bad.get<config::DiscoveryConfig>(), std::invalid_argument);
    }
}

TEST(PeerDiscovery, ForwardingConsumesHopsAndTimeAndNeverExtendsAnEarlierLimit) {
    config::ServicePolicy cfg;
    cfg.pricing.source_policy = Policy::Sovereign;
    const auto start = discovery::Clock::now();
    discovery::Advertisement first(cfg, start);
    const std::string id(64, 'a');
    first.local(id, 1h);
    const auto item = first.services().at(0);
    EXPECT_EQ(item.size(), 5u);
    EXPECT_EQ(item.at("service"), "prices");
    EXPECT_EQ(item.at("hops"), 1);
    EXPECT_EQ(item.at("valid_for_seconds"), 120);
    const auto routes = discovery::received({{"services", first.services()}}, cfg, start);
    ASSERT_EQ(routes.size(), 1u);
    cfg.discovery.max_hops = 7;
    discovery::Advertisement second(cfg, start + 31s);
    second.relay(routes);
    const auto forwarded = second.services();
    ASSERT_EQ(forwarded.size(), 1u);
    EXPECT_EQ(forwarded.at(0).at("hops"), 2);
    EXPECT_EQ(forwarded.at(0).at("max_hops"), 3);
    EXPECT_EQ(forwarded.at(0).at("valid_for_seconds"), 89);
    cfg.discovery.accept_max_hops = 1;
    EXPECT_TRUE(discovery::received({{"services", forwarded}}, cfg, start + 31s).empty());
    cfg.discovery.accept_max_hops = 3;
    const auto two = discovery::received({{"services", forwarded}}, cfg, start + 31s);
    discovery::Advertisement third(cfg, start + 62s);
    third.relay(two);
    ASSERT_EQ(third.services().at(0).value("hops", 0), 3);
    const auto three = discovery::received({{"services", third.services()}}, cfg, start + 62s);
    ASSERT_EQ(three.size(), 1u);
    discovery::Advertisement fourth(cfg, start + 93s);
    fourth.relay(three);
    EXPECT_TRUE(fourth.services().empty());
    discovery::Advertisement expired(cfg, start + 120s);
    expired.relay(routes);
    EXPECT_TRUE(expired.services().empty());
    cfg.discovery.max_hops = 1;
    discovery::Advertisement direct(cfg, start);
    direct.relay(routes);
    EXPECT_TRUE(direct.services().empty());
    direct.local(id, 8s);
    EXPECT_EQ(direct.services().at(0).value("valid_for_seconds", 0), 8);
}

TEST(PeerDiscovery, ARouteIsNeverPublisherTrustAndCannotBypassSourcePolicy) {
    config::ServicePolicy cfg;
    const auto now = discovery::Clock::now();
    const auto trust = pricing::pinnedPriceCatalogTrust();
    ASSERT_FALSE(trust.key_ids.empty());
    const auto& hosted = trust.key_ids.front();
    const std::string independent(64, 'e');
    cfg.pricing.source_policy = Policy::SovereignWithCloudFallback;
    discovery::Advertisement source(cfg, now);
    source.local(hosted, 1h);
    source.local(independent, 1h);
    const nlohmann::json data{{"services", source.services()}};
    const auto routes = discovery::received(data, cfg, now);
    ASSERT_EQ(routes.size(), 2u);
    cfg.pricing.source_policy = Policy::Sovereign;
    const auto allowed = discovery::received(data, cfg, now);
    ASSERT_EQ(allowed.size(), 1u);
    EXPECT_EQ(allowed.front().publisher, independent);
    discovery::Advertisement relay(cfg, now);
    relay.relay(routes);
    relay.local(independent, 30s);
    ASSERT_EQ(relay.services().size(), 1u);
    EXPECT_EQ(relay.services().front().value("hops", 0), 1);
    EXPECT_FALSE(trust.hasKey(independent));
    for (bool enabled : {false, true}) {
        cfg.pricing.enabled = enabled;
        cfg.pricing.source_policy = enabled ? Policy::Undecided : Policy::SovereignWithCloudFallback;
        EXPECT_TRUE(discovery::received(data, cfg, now).empty());
        discovery::Advertisement silent(cfg, now);
        silent.local(independent, 30s);
        silent.relay(routes);
        EXPECT_TRUE(silent.services().empty());
    }
}

TEST(PeerDiscovery, InvalidOrOversizedSnapshotsCannotSmuggleFieldsOrWrapLimits) {
    config::ServicePolicy cfg;
    cfg.pricing.source_policy = Policy::Sovereign;
    const auto now = discovery::Clock::now();
    discovery::Advertisement source(cfg, now);
    const std::string id(64, 'd');
    source.local(id, 1h);
    const auto good = source.services().at(0);
    using Json = nlohmann::json;
    const Json bad = {{"address", "example.invalid"}, {"service", "other"}, {"publisher_id", std::string(64, 'G')},
                      {"hops", 0}, {"max_hops", 17}, {"valid_for_seconds", 121}};
    for (const auto& [key, value] : bad.items()) {
        auto item = good;
        item[key] = value;
        EXPECT_TRUE(discovery::received({{"services", Json::array({item})}}, cfg, now).empty()) << key;
    }
    for (const auto& n : Json::array({-1, 0, 1.5, 4294967297ULL, true, "1", nullptr})) {
        auto item = good;
        item["valid_for_seconds"] = n;
        EXPECT_TRUE(discovery::received({{"services", Json::array({item})}}, cfg, now).empty());
    }
    EXPECT_TRUE(discovery::received(Json::object(), cfg, now).empty());
    EXPECT_TRUE(discovery::received({{"services", Json::object()}}, cfg, now).empty());
    const Json oversized = Json::array_t(discovery::kMaxOffers + 1, good);
    EXPECT_TRUE(discovery::received({{"services", oversized}}, cfg, now).empty());
}

TEST(PeerDiscovery, TooManyRelaysCannotCrowdOutALocalOffer) {
    config::ServicePolicy cfg;
    cfg.pricing.source_policy = Policy::Sovereign;
    const auto now = discovery::Clock::now();
    discovery::Advertisement ad(cfg, now);
    discovery::Routes routes;
    for (std::size_t i = 0; i < discovery::kMaxOffers + 3; ++i) {
        const auto text = std::to_string(i);
        routes.push_back({std::string(64 - text.size(), '0') + text, 1, 3, now + 90s});
    }
    ad.relay(routes);
    const std::string local(64, 'f');
    ad.local(local, 2s);
    const auto offers = ad.services();
    ASSERT_EQ(offers.size(), discovery::kMaxOffers);
    EXPECT_EQ(offers.back().at("publisher_id"), local);
    EXPECT_EQ(offers.back().at("hops"), 1);
}

TEST(PeerDiscovery, OnlyCurrentAuthorizedIntactSignedBundlesAreOffered) {
    Harness h;
    auto store = h.store();
    EXPECT_TRUE(store->availableBundles().empty());
    const auto fetched = store->refresh(true);
    ASSERT_TRUE(fetched.ok) << fetched.error;
    const auto& id = fetched.catalog.publisher_id;
    const auto bundles = store->availableBundles();
    ASSERT_EQ(bundles.size(), 1u);
    EXPECT_EQ(bundles.at(id), fixture::expiresAt());
    h.cfg.source_policy = Policy::Sovereign;
    EXPECT_TRUE(h.store()->availableBundles().empty());
    *h.now = fixture::expiresAt();
    EXPECT_TRUE(store->availableBundles().empty());
    *h.now = fixture::validNow();
    const auto path = store->cachedBundlePath(id);
    ASSERT_TRUE(path);
    std::ofstream(*path) << "{}";
    EXPECT_TRUE(store->availableBundles().empty());
    EXPECT_TRUE(store->getProfile(kB2).ok);
    EXPECT_EQ(h.transport->urls.size(), 1u);
}

namespace relay = peer::prices;

TEST(PeerPrices, OnlyDirectPublishersAndBoundedReferrals) {
    using nlohmann::json;
    const auto now = discovery::Clock::now();
    const auto id = fixture::fixturePublisherId();
    const auto pem = fixture::fixturePublicKeyPem();
    discovery::Route route{id, 1, 4, now + 90s};
    json ping{{"price_publisher", pem.substr(pem.find('\n') + 1, 60)}};
    const auto direct = relay::publisher(ping, {route});
    ASSERT_TRUE(direct);
    EXPECT_EQ(direct->pem, pem);
    route.hops = 2;
    EXPECT_FALSE(relay::publisher(ping, {route}));
    route.hops = 1;
    ping["price_publisher"] = pem;
    EXPECT_FALSE(relay::publisher(ping, {route}));
    const std::string source(64, 'a'), own(64, 'b'), via(64, 'c');
    relay::Referral intro{source, "publisher.example:36972", id, 0, 4, now + 90s};
    ping["price_pairs"] = json::array({relay::forward(intro, 3, now)});
    EXPECT_TRUE(relay::referrals(ping, {route}, via, own, now).empty());
    const auto first = relay::referrals(ping, {route}, source, own, now);
    ASSERT_EQ(first.size(), 1u);
    EXPECT_TRUE(relay::forward(first.front(), 1, now).is_null());
    EXPECT_TRUE(relay::forward(first.front(), 3, now + 90s).is_null());
    ping["price_pairs"] = json::array({relay::forward(first.front(), 2, now + 5s)});
    EXPECT_TRUE(relay::referrals(ping, {route}, via, own, now).empty());
    route.hops = 2;
    const auto second = relay::referrals(ping, {route}, via, own, now + 5s);
    ASSERT_EQ(second.size(), 1u);
    EXPECT_EQ(second.front().until, now + 90s);
    EXPECT_TRUE(relay::forward(second.front(), 3, now + 5s).is_null());
    ping["price_pairs"][0]["hops"] = -1;
    EXPECT_TRUE(relay::referrals(ping, {route}, via, own, now).empty());
}

TEST(PeerPrices, WithdrawnPairStopsCachedPricesStandbyAndRelayAndNeverGrantsHttpTrust) {
    Harness h;
    h.cfg.source_policy = Policy::Sovereign;
    h.hosted = {};
    const auto id = fixture::fixturePublisherId();
    auto pem = fixture::fixturePublicKeyPem();
    h.peerKey = [&](const std::string&) { return pem; };
    auto store = h.store();
    const std::array targets{kB2};
    ASSERT_TRUE(store->acceptPeerCatalog(id, fixtureBundle(), targets));
    ASSERT_TRUE(store->getProfile(kB2).ok);
    const auto artifact = store->verifyArtifact(id, fixtureBundle());
    ASSERT_TRUE(artifact);
    EXPECT_FALSE(store->permitsArtifact(std::string(64, 'a')));
    EXPECT_FALSE(store->refresh(true).ok);
    EXPECT_TRUE(h.transport->urls.empty());
    pem.clear();
    EXPECT_FALSE(store->getProfile(kB2).ok);
    EXPECT_FALSE(store->status(true).active);
    EXPECT_FALSE(store->currentArtifact(*artifact));
    EXPECT_FALSE(store->coversStandby(id, targets));
    EXPECT_FALSE(store->permitsPeerAcquisition(id));
    pem = fixture::fixturePublicKeyPem();
    h.hosted = testKeyTrust();
    EXPECT_FALSE(h.store()->permitsArtifact(id)) << "a Cloud publisher cannot be relabeled independent";
    h.hosted = {};
    h.cfg.source_policy = Policy::SovereignWithCloudFallback;
    EXPECT_FALSE(h.store()->refresh(true).ok);
    EXPECT_TRUE(h.transport->urls.empty());
}

TEST(PeerPrices, HopBudgetIncludesTraversedLinksAndTheRemainingAdvertisedDistance) {
    using nlohmann::json;
    const auto id = fixture::fixturePublisherId();
    const json payload{{"publisher_id", id}, {"hops", 1}, {"max_hops", 3}, {"offset", 0}};
    const auto req = relay::parse(payload);
    ASSERT_TRUE(req);
    const auto now = discovery::Clock::now();
    discovery::Route route{id, 2, 3, now + 1s};
    config::DiscoveryConfig limits;
    EXPECT_TRUE(req->permits(route, limits, now));
    EXPECT_FALSE(req->permits(route, limits, now + 1s));
    limits.accept_max_hops = 1;
    EXPECT_FALSE(req->permits(route, limits, now));
    limits.accept_max_hops = 3;
    limits.price_max_hops = 1;
    EXPECT_FALSE(req->permits(route, limits, now));
    limits.price_max_hops = 3;
    limits.max_hops = 2;
    EXPECT_FALSE(req->permits(route, limits, now));
    limits.max_hops = 3;
    route.max_hops = 2;
    EXPECT_FALSE(req->permits(route, limits, now));
    for (const json& bad : std::vector<json>{{{"hops", 0}}, {{"hops", 4}}, {{"hops", 1.0}},
             {{"max_hops", 17}}, {{"offset", 2}}, {{"offset", -1}}, {{"offset", pricing::kPriceCatalogBundleMaxBytes}},
             {{"publisher_id", std::string(64, 'A')}}, {{"publisher_id", "../"}}, {{"address", "x"}}}) {
        auto changed = payload;
        changed.update(bad);
        EXPECT_FALSE(relay::parse(changed)) << changed;
    }
}

TEST(PeerPrices, ReadsExactSignedBytesAcrossFramesWithoutChangingEstimates) {
    using nlohmann::json;
    Harness h;
    const auto store = h.store();
    const auto id = fixture::fixturePublisherId();
    const auto bytes = fixtureBundle() + std::string(4 * relay::kChunk, ' ');
    const auto source = store->verifyArtifact(id, bytes);
    ASSERT_TRUE(source);
    const relay::Request request{id, 1, 3, 0};
    std::size_t calls = 0;
    const auto result = relay::fetch(*store, request, [&](const json& payload) {
        const auto part = relay::parse(payload);
        EXPECT_TRUE(part);
        EXPECT_EQ(part.value().offset, calls++ * relay::kChunk);
        auto answer = relay::chunk(*source, part->offset);
        EXPECT_LT(answer.dump().size(), 1024u * 1024u);
        return answer;
    });
    ASSERT_TRUE(result);
    EXPECT_EQ(result->bytes, bytes);
    EXPECT_EQ(result->expires, fixture::expiresAt());
    EXPECT_EQ(calls, 5u);
    EXPECT_TRUE(store->availableBundles().empty());
    EXPECT_FALSE(store->getProfile(kB2).ok);
    EXPECT_TRUE(h.transport->urls.empty());
    for (const json& bad : std::vector<json>{{{"offset", 0}}, {{"total", pricing::kPriceCatalogBundleMaxBytes + 1}},
             {{"sha256", std::string(64, '1')}}, {{"bytes_base64", "AA=="}}}) {
        EXPECT_FALSE(relay::fetch(*store, request, [&](const json& payload) {
            const auto offset = payload.at("offset").get<std::size_t>();
            auto answer = relay::chunk(*source, offset);
            if (offset) answer.update(bad);
            return answer;
        }));
    }
    *h.now = fixture::expiresAt();
    EXPECT_FALSE(store->currentArtifact(*source));
    EXPECT_FALSE(store->verifyArtifact(id, bytes));
}

TEST(PeerPrices, TrustOriginAndRollbackAreCheckedWithoutAdoptingTheResponse) {
    Harness h;
    const auto id = fixture::fixturePublisherId();
    auto files = fixture::fixtureFiles();
    files.at("manifest.json") += " ";
    EXPECT_FALSE(h.store()->verifyArtifact(id, pricing::packPriceCatalogBundle(files)));
    h.independent = h.hosted;
    h.cfg.source_policy = Policy::Sovereign;
    EXPECT_FALSE(h.store()->permitsArtifact(id)) << "configured copies of hosted keys remain hosted";
    h.hosted = {};
    const test_support::price_signing::TestSigner signer;
    const auto other = pricing::priceKeyId(signer.publicPem());
    h.own = pricing::priceCatalogTrustFromPem({signer.publicPem()}, "own");
    auto store = h.store();
    EXPECT_FALSE(store->verifyArtifact(other, fixtureBundle()));
    EXPECT_FALSE(store->permitsArtifact(std::string(64, 'f')));
    const auto older = pricing::packPriceCatalogBundle(resigned(signer));
    auto copy = store->verifyArtifact(other, older);
    ASSERT_TRUE(copy);
    ASSERT_TRUE(store->acceptOwnCatalog(pricing::packPriceCatalogBundle(resigned(signer, "2026-12-09T13:30:00Z"))).ok);
    EXPECT_FALSE(store->currentArtifact(*copy));
    EXPECT_FALSE(store->verifyArtifact(other, older));
    ASSERT_TRUE(store->localArtifact(other));
    EXPECT_NE(store->localArtifact(other)->bytes, older);
    h.cfg.enabled = false;
    EXPECT_FALSE(h.store()->localArtifact(other));
}

TEST(PeerPrices, RankOnlyLiveTrustedOffersByDistanceThenFreshnessUptimeAndLatency) {
    Harness h;
    auto store = h.store();
    const auto id = fixture::fixturePublisherId();
    const auto now = discovery::Clock::now();
    const relay::Selection selection{*store, {}, [] { return false; }};
    const std::vector<relay::Path> paths{
        {1, {id, 2, 3, now + 100s}, 2h, 5},
        {2, {id, 1, 3, now + 40s}, 1h, 9},
        {3, {id, 1, 3, now + 40s}, 1h, 4},
        {4, {id, 1, 3, now + 40s}, 2h, 7},
        {5, {id, 1, 3, now + 50s}, 1h, 7},
        {5, {id, 2, 3, now + 70s}, 1h, 7},
        {6, {id, 1, 3, now}, 1h, 5},
        {7, {std::string(64, 'a'), 1, 3, now + 90s}, 1h, 5}};
    auto ranked = relay::rank(paths, selection, {}, now);
    std::vector<uint32_t> ids;
    for (const auto& path : ranked) ids.push_back(path.peer);
    EXPECT_EQ(ids, (std::vector<uint32_t>{5, 4, 3, 2, 1}));
    config::DiscoveryConfig limits;
    limits.max_hops = 0;
    limits.accept_max_hops = 1;
    EXPECT_EQ(relay::rank(paths, selection, limits, now).size(), 4u);
    limits.accept_max_hops = 0;
    EXPECT_TRUE(relay::rank(paths, selection, limits, now).empty());
}

TEST(PeerPrices, StartupGraceDelaysHttpOnlyAndCancellationNeverFallsThrough) {
    Harness h;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    const auto noOffer = []() -> std::optional<bool> { return std::nullopt; };
    const auto waitForLinks = [] { return false; };
    EXPECT_FALSE(refresher.tick(*store, true, *h.now, noOffer, waitForLinks).fetched);
    EXPECT_TRUE(h.transport->urls.empty());
    EXPECT_TRUE(refresher.tick(*store, true, *h.now + 10s, noOffer, [] { return true; }).ok);
    ASSERT_EQ(h.transport->urls.size(), 1u);
    EXPECT_FALSE(refresher.tick(*store, true, *h.now + 25h, [] { return false; }, waitForLinks).fetched);
    EXPECT_EQ(h.transport->urls.size(), 1u);
}

TEST(PeerPrices, PeerBeforeHttpAndNoDistanceResetEvenAfterRestart) {
    Harness h;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    const auto id = fixture::fixturePublisherId();
    const std::vector<pricing::PriceProfileTarget> targets{kB2, kR2};
    unsigned calls = 0;
    const auto peer = [&] {
        ++calls;
        return store->acceptPeerCatalog(id, fixtureBundle(), targets);
    };
    EXPECT_FALSE(refresher.tick(*store, false, *h.now, peer).fetched);
    EXPECT_EQ(calls, 0u);
    EXPECT_TRUE(refresher.tick(*store, true, *h.now, peer).ok);
    EXPECT_EQ(store->getProfile(kB2).source, "peer");
    EXPECT_TRUE(store->availableBundles().empty());
    EXPECT_FALSE(store->cachedBundlePath(id));
    EXPECT_FALSE(refresher.tick(*store, true, *h.now + 5min, peer).fetched);
    EXPECT_EQ(calls, 1u);
    refresher.routesChanged();
    EXPECT_FALSE(refresher.tick(*store, true, *h.now + 4min, peer).fetched);
    EXPECT_TRUE(refresher.tick(*store, true, *h.now + 5min, peer).ok);
    EXPECT_EQ(calls, 2u);
    const auto restarted = h.store();
    EXPECT_TRUE(restarted->getProfile(kB2).ok);
    EXPECT_TRUE(restarted->availableBundles().empty());
    EXPECT_TRUE(h.transport->urls.empty());
    EXPECT_TRUE(restarted->refresh(true).ok);
    EXPECT_EQ(restarted->availableBundles().count(id), 1u) << "acquired independently over HTTP";
}

TEST(PeerPrices, IncompleteOrUntrustedPeerFallsThroughOnlyToAnAuthorizedSource) {
    Harness h;
    const auto id = fixture::fixturePublisherId();
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    auto other = kB2;
    other.provider = "absent";
    const std::vector<pricing::PriceProfileTarget> targets{kB2, other};
    auto result = refresher.tick(*store, true, *h.now, [&] {
        return store->acceptPeerCatalog(id, fixtureBundle(), targets);
    });
    EXPECT_TRUE(result.ok);
    EXPECT_EQ(h.transport->urls.size(), 1u);
    h.cfg.source_policy = Policy::Sovereign;
    h.transport->urls.clear();
    store = h.store();
    pricing::PriceCatalogRefresher sovereign;
    const std::vector<pricing::PriceProfileTarget> required{kB2};
    EXPECT_FALSE(sovereign.tick(*store, true, *h.now, [&] {
        return store->acceptPeerCatalog(id, fixtureBundle(), required);
    }).fetched);
    EXPECT_TRUE(h.transport->urls.empty());
    h.independent = h.hosted;
    h.hosted = {};
    h.cache = freshDir("peer-sovereign");
    store = h.store();
    pricing::PriceCatalogRefresher independent;
    EXPECT_TRUE(independent.tick(*store, true, *h.now, [&] {
        return store->acceptPeerCatalog(id, fixtureBundle(), required);
    }).ok);
    EXPECT_EQ(store->getProfile(kB2).source, "peer");
    EXPECT_TRUE(h.transport->urls.empty());
    for (const bool disabled : {false, true}) {
        h.cfg.enabled = !disabled;
        h.cfg.source_policy = disabled ? Policy::Sovereign : Policy::Undecided;
        auto blocked = h.store();
        EXPECT_FALSE(independent.tick(*blocked, true, *h.now + 2h, [] {
            ADD_FAILURE() << "blocked pricing must not query peers";
            return true;
        }).fetched);
    }
}

TEST(PeerPrices, OnlyDirectLiveScrapersCanWinAndTiesCannotMakeBothDefer) {
    const auto now = discovery::Clock::now();
    const std::string a(64, 'a'), b(64, 'b');
    discovery::Routes offers{{a, 1, 3, now + 120s}};
    nlohmann::json ping{{"time", 200}, {"price_scraper", {{"publisher_id", a}, {"started_at", 100}}}};
    auto leader = relay::scraper(ping, offers, now);
    ASSERT_TRUE(leader);
    EXPECT_TRUE(relay::outranks(*leader, b, 101, now));
    EXPECT_FALSE(relay::outranks(*leader, b, 99, now));
    EXPECT_TRUE(relay::outranks(*leader, b, 100, now));
    EXPECT_FALSE(relay::outranks({b, 100, now + 90s}, a, 100, now));
    EXPECT_FALSE(relay::outranks(*leader, b, 101, now + 90s));
    EXPECT_FALSE(relay::outranks(*leader, a, 101, now));
    offers.front().hops = 2;
    EXPECT_FALSE(relay::scraper(ping, offers, now));
    offers.front().hops = 1;
    ping["price_scraper"]["started_at"] = 201;
    EXPECT_FALSE(relay::scraper(ping, offers, now));
    ping["price_scraper"]["started_at"] = -1;
    EXPECT_FALSE(relay::scraper(ping, offers, now));
}

TEST(PeerPrices, StandbyRequiresIndependentVerifiedCoverageAndTimeForTakeover) {
    Harness h;
    const auto id = fixture::fixturePublisherId();
    const std::vector<pricing::PriceProfileTarget> targets{kB2};
    auto hosted = h.store();
    EXPECT_TRUE(hosted->refresh(true).ok);
    EXPECT_FALSE(hosted->coversStandby(id, targets));
    h.cache = freshDir("standby");
    h.independent = h.hosted;
    h.hosted = {};
    auto store = h.store();
    EXPECT_FALSE(store->coversStandby(id, targets));
    ASSERT_TRUE(store->acceptPeerCatalog(id, fixtureBundle(), targets));
    EXPECT_TRUE(store->coversStandby(id, targets));
    h.hosted = pricing::priceCatalogTrustFromPem({otherKeyPem()}, "different hosted publisher");
    h.bot->state = "standby";
    EXPECT_FALSE(h.store()->permitsPeerAcquisition(h.hosted.key_ids.front()));
    EXPECT_FALSE(store->coversStandby(id, std::vector<pricing::PriceProfileTarget>{kB2, kR2}));
    *h.now = fixture::expiresAt() - 12h;
    EXPECT_FALSE(store->coversStandby(id, targets));
}

TEST(PriceCatalog, TheFixtureBundleIsExactlyTheFixtureFiles) {
    EXPECT_EQ(pricing::unpackPriceCatalogBundle(fixtureBundle()), fixture::fixtureFiles())
        << "core/test-assets/pricing/make_bundle.py rebuilds it";
}

TEST(PriceCatalog, OneBundleRequestVerifiesEveryProfileUnderTheKey) {
    Harness h;
    auto store = h.store();
    const auto result = store->refresh(/*needed=*/true);
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_TRUE(result.changed);
    EXPECT_EQ(result.requests, 1u);
    EXPECT_EQ(h.transport->urls, std::vector<std::string>{kBundleUrl});
    EXPECT_EQ(result.catalog.generated_at, "2026-12-09T12:30:00Z");
    EXPECT_EQ(result.catalog.listed.size(), 22u);
    EXPECT_EQ(result.catalog.size(), 22u) << "the whole catalog, never a per-provider selection";
    EXPECT_EQ(result.catalog.publisher_id, fixture::fixturePublisherId());
    EXPECT_EQ(result.catalog.publisher_id.size(), 64u);
    EXPECT_EQ(result.catalog.origin, pricing::CatalogOrigin::Hosted);

    const auto b2 = store->getProfile(kB2);
    ASSERT_TRUE(b2.ok) << b2.error;
    EXPECT_TRUE(b2.signature_verified);
    EXPECT_FALSE(b2.stale);
    EXPECT_EQ(b2.source, "api");
    EXPECT_EQ(b2.profile.expires_at, "2026-12-12T12:30:00Z");
    EXPECT_EQ(b2.age_seconds, 12 * 3600);
    EXPECT_TRUE(store->getProfile(kR2).ok);

    // The bundle's exact bytes are cached for relay, and a restarted node loads the
    // verified catalog without a request.
    const auto bundlePath = store->cachedBundlePath(result.catalog.publisher_id);
    ASSERT_TRUE(bundlePath);
    EXPECT_EQ(readFile(*bundlePath), fixtureBundle());
    h.transport->urls.clear();
    const auto cached = h.store()->getProfile(kB2);
    ASSERT_TRUE(cached.ok) << cached.error;
    EXPECT_EQ(cached.source, "disk-cache");
    EXPECT_TRUE(h.transport->urls.empty());
}

TEST(PriceCatalog, TheRequestIsTheSameWhateverTheUpstreams) {
    const std::vector<pricing::PriceSubject> b2Only{b2Upstream()};
    const std::vector<pricing::PriceSubject> awsAndB2{awsUpstream(), b2Upstream()};
    std::vector<std::vector<std::string>> asked;
    for (const auto& upstreams : {b2Only, awsAndB2}) {
        Harness h;
        auto store = h.store();
        pricing::PriceCatalogRefresher refresher;
        const auto tick = refresher.tick(*store, !pricing::upstreamPriceTargets(upstreams).empty(), *h.now);
        ASSERT_TRUE(tick.fetched && tick.ok) << tick.error;
        asked.push_back(h.transport->urls);
    }
    EXPECT_EQ(asked[0], std::vector<std::string>{kBundleUrl});
    EXPECT_EQ(asked[0], asked[1]) << "nothing in the request depends on the node's providers";
}

TEST(PriceCatalog, ANodeWithNoUpstreamMakesNoRequest) {
    EXPECT_TRUE(pricing::upstreamPriceTargets({}).empty());
    const std::vector<pricing::PriceSubject> generic{
        {.profile = storage::s3::provider::resolve(vault::model::S3Provider::Other),
         .key = keyFor(vault::model::S3Provider::Other, "us-east-1"), .tier = std::nullopt}};
    EXPECT_TRUE(pricing::upstreamPriceTargets(generic).empty()) << "a provider the catalog doesn't price needs nothing";

    Harness h;
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    for (int i = 0; i < 3; ++i) {
        EXPECT_FALSE(refresher.tick(*store, /*needed=*/false, *h.now).fetched);
        *h.now += 1h;
    }
    EXPECT_EQ(store->refresh(false).requests, 0u);
    EXPECT_TRUE(h.transport->urls.empty());
}

// ---- a bundle that must be refused, and the cached catalog it must not touch ----------------------------------------

struct RejectCase {
    std::string name;
    std::string body;
    std::string expect;
};

TEST(PriceCatalog, ABadBundleIsRejectedAndTheCachedCatalogStays) {
    const auto files = fixture::fixtureFiles();
    const auto href = std::string("profiles/backblaze-b2/global/standard.json");
    std::vector<RejectCase> cases;
    {
        auto f = files;
        f.at(href).replace(f.at(href).find("0.00695"), 7, "0.00001");
        cases.push_back({"tampered profile", pricing::packPriceCatalogBundle(f), href + " signature verification failed"});
    }
    {
        auto f = files;
        f.erase(href);
        f.erase(href + ".sig");
        cases.push_back({"missing listed profile", pricing::packPriceCatalogBundle(f), href + " is missing"});
    }
    {
        auto f = files;
        f.emplace("profiles/extra/global/standard.json", "{}");
        cases.push_back({"unlisted file", pricing::packPriceCatalogBundle(f), "unlisted file in the price catalog"});
    }
    {
        auto f = files;
        auto& m = f.at("manifest.json");
        m.replace(m.find("2026-12-12T12:30:00Z"), 20, "2027-12-12T12:30:00Z");
        cases.push_back({"bad manifest signature", pricing::packPriceCatalogBundle(f),
                         "manifest.json signature verification failed"});
    }
    cases.push_back({"oversize", std::string(pricing::kPriceCatalogBundleMaxBytes + 1, ' '), "larger than"});
    cases.push_back({"not a bundle", R"({"kind":"vaulthalla.price_manifest","files":{}})", "not a price catalog bundle"});
    cases.push_back({"unsafe path", R"({"kind":"vaulthalla.price_catalog_bundle","schema_version":"1.0","files":{"../x":""}})",
                     "unsafe path"});

    for (const auto& c : cases) {
        Harness h;
        auto store = h.store();
        ASSERT_TRUE(store->refresh(true).ok) << c.name;
        const auto before = readFile(h.cache / fixture::fixturePublisherId() / "current");

        h.transport->bundle = c.body;
        const auto result = store->refresh(true);
        EXPECT_FALSE(result.ok) << c.name;
        EXPECT_NE(result.error.find(c.expect), std::string::npos) << c.name << ": " << result.error;

        const auto b2 = store->getProfile(kB2);
        ASSERT_TRUE(b2.ok) << c.name << ": " << b2.error;
        EXPECT_EQ(b2.profile.raw.dump().find("0.00001"), std::string::npos) << c.name;
        EXPECT_EQ(readFile(h.cache / fixture::fixturePublisherId() / "current"), before) << c.name;
        EXPECT_TRUE(h.store()->getProfile(kB2).ok) << c.name << ": the disk cache is intact";
    }
}

TEST(PriceCatalog, ASignatureByAnotherKeyIsRejected) {
    Harness h;
    h.hosted = pricing::priceCatalogTrustFromPem({otherKeyPem()}, "pinned key");
    auto store = h.store();
    const auto result = store->refresh(true);
    EXPECT_FALSE(result.ok);
    EXPECT_NE(result.error.find("no pinned key verifies the signature"), std::string::npos) << result.error;
    EXPECT_FALSE(store->getProfile(kB2).ok);

    // Nor is a disk cache signed by another key loaded.
    Harness other;
    other.cache = fixture::copyFixture();
    other.hosted = pricing::priceCatalogTrustFromPem({otherKeyPem()}, "pinned key");
    EXPECT_FALSE(other.store()->getProfile(kB2).ok);
}

// ---- rollback ------------------------------------------------------------------------------------------------------

TEST(PriceCatalog, AnOlderCatalogFromTheSamePublisherIsRefused) {
    const test_support::price_signing::TestSigner signer;
    Harness h;
    h.hosted = pricing::priceCatalogTrustFromPem({signer.publicPem()}, "pinned key");
    auto store = h.store();

    h.transport->bundle = pricing::packPriceCatalogBundle(resigned(signer, "2026-12-09T12:30:00Z", "20261209T120000Z"));
    ASSERT_TRUE(store->refresh(true).ok);

    // The same catalog again: accepted, nothing replaced.
    const auto again = store->refresh(true);
    EXPECT_TRUE(again.ok) << again.error;
    EXPECT_FALSE(again.changed);

    // Published earlier: refused.
    h.transport->bundle = pricing::packPriceCatalogBundle(resigned(signer, "2026-12-08T12:30:00Z", "20261208T120000Z"));
    auto rollback = store->refresh(true);
    EXPECT_FALSE(rollback.ok);
    EXPECT_NE(rollback.error.find("refused an older catalog"), std::string::npos) << rollback.error;
    EXPECT_EQ(store->activeGeneratedAt(), "2026-12-09T12:30:00Z");

    // Same publication time, an earlier catalog_version: refused too.
    h.transport->bundle = pricing::packPriceCatalogBundle(resigned(signer, "2026-12-09T12:30:00Z", "20261209T110000Z"));
    EXPECT_FALSE(store->refresh(true).ok);

    // A restarted node keeps refusing it: the cached catalog is the newer one.
    EXPECT_FALSE(h.store()->refresh(true).ok);

    // Newer: accepted.
    h.transport->bundle = pricing::packPriceCatalogBundle(resigned(signer, "2026-12-10T12:30:00Z", "20261210T120000Z"));
    const auto newer = store->refresh(true);
    EXPECT_TRUE(newer.ok && newer.changed) << newer.error;
    EXPECT_EQ(store->activeGeneratedAt(), "2026-12-10T12:30:00Z");
}

TEST(PriceCatalog, ARefetchNeverExtendsValidity) {
    Harness h;
    auto store = h.store();
    ASSERT_TRUE(store->refresh(true).ok);
    *h.now = fixture::expiresAt() + 1h;
    ASSERT_TRUE(store->refresh(true).ok) << "the same catalog served again";
    const auto lookup = store->getProfile(kB2);
    ASSERT_TRUE(lookup.ok);
    EXPECT_TRUE(lookup.stale) << "staleness is the profile's own expires_at, not when it was fetched";
}

// ---- the source policy ---------------------------------------------------------------------------------------------

TEST(PriceCatalogPolicy, UndecidedAcquiresNothingAndUsesNothing) {
    Harness h;
    h.cfg.source_policy = Policy::Undecided;
    h.cache = fixture::copyFixture();  // a catalog already on disk, verifiable under the hosted key
    h.hosted = testKeyTrust();
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched);
    EXPECT_EQ(store->refresh(true).requests, 0u);
    EXPECT_FALSE(store->getProfile(kB2, /*refreshSoon=*/true).ok);
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched) << "a lookup's refresh request changes nothing";
    EXPECT_TRUE(h.transport->urls.empty());

    sync::model::S3CostEstimate planned;
    planned.put_requests = 10;
    const auto report = pricing::estimatePlannedS3Sync(b2Upstream(), planned, {}, store.get());
    EXPECT_FALSE(report.available);
    EXPECT_TRUE(report.supported);
    EXPECT_TRUE(report.estimated_cost.empty());
    EXPECT_NE(report.unavailable_reason.find("a pricing source has not been chosen"), std::string::npos)
        << report.unavailable_reason;
    EXPECT_TRUE(nlohmann::json(report).at("estimated_cost").is_null()) << "unknown is never zero";

    const auto status = store->status(true);
    EXPECT_EQ(status.state, "unavailable");
    EXPECT_FALSE(status.acquisition_active);
    EXPECT_NE(status.reason.find("a pricing source has not been chosen"), std::string::npos);
}

TEST(PriceCatalogPolicy, FullSovereigntyNeverContactsOrUsesTheHostedCatalog) {
    Harness h;
    h.cfg.source_policy = Policy::Sovereign;
    h.cache = fixture::copyFixture();  // cached while Cloud Fallback was chosen: hosted
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched);
    EXPECT_EQ(store->refresh(true).requests, 0u);
    EXPECT_TRUE(h.transport->urls.empty());

    h.bot->state = "not_installed";
    const auto lookup = store->getProfile(kB2);
    EXPECT_FALSE(lookup.ok) << "a cached hosted catalog is never used under Full Sovereignty";
    EXPECT_NE(lookup.error.find("this node's own price bot is not installed"), std::string::npos) << lookup.error;

    const auto status = store->status(true);
    EXPECT_FALSE(status.active);
    ASSERT_EQ(status.cached.size(), 1u);
    EXPECT_EQ(status.cached[0].origin, pricing::CatalogOrigin::Hosted);
    EXPECT_FALSE(status.cached[0].authorized);
    EXPECT_EQ(status.state, "unavailable");
    EXPECT_NE(status.reason.find("this node's own price bot is not installed"), std::string::npos) << status.reason;
    EXPECT_NE(status.acquisition_blocked.find("own price bot is its source"), std::string::npos);
    EXPECT_EQ(status.managed_bot.state, "not_installed");
    EXPECT_TRUE(std::filesystem::exists(h.cache / fixture::fixturePublisherId())) << "kept on disk";

    // Choosing Cloud Fallback authorizes it again, without a fetch.
    Harness fallback = h;
    fallback.cfg.source_policy = Policy::SovereignWithCloudFallback;
    EXPECT_TRUE(fallback.store()->getProfile(kB2).ok);
}

TEST(PriceCatalogPolicy, FullSovereigntyUsesAnIndependentPublisher) {
    Harness h;
    h.cfg.source_policy = Policy::Sovereign;
    h.cfg.storage_rates_api.signature_public_key_path = fixture::fixtureDir() / "public-key.pem";
    h.hosted = pricing::priceCatalogTrustFromPem({otherKeyPem()}, "pinned key");
    h.independent = testKeyTrust("configured key");
    auto store = h.store();
    const auto result = store->refresh(true);
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.catalog.origin, pricing::CatalogOrigin::Independent);
    EXPECT_TRUE(store->getProfile(kB2).ok);

    // An independent key never makes Vaulthalla Cloud's host acceptable under Full Sovereignty.
    Harness cloud = h;
    cloud.transport = std::make_shared<FixtureTransport>();
    cloud.cache = freshDir("cloud");
    cloud.cfg.storage_rates_api.base_url = "https://storage-rates-api.vaulthalla.cloud";
    auto refused = cloud.store();
    EXPECT_EQ(refused->refresh(true).requests, 0u);
    EXPECT_NE(refused->acquisitionBlocked(true).value_or("").find("Vaulthalla Cloud"), std::string::npos);
    EXPECT_TRUE(cloud.transport->urls.empty());

    // A catalog signed by a pinned (hosted) key stays hosted even when the same key is configured: refused.
    Harness laundered = h;
    laundered.transport = std::make_shared<FixtureTransport>();
    laundered.cache = freshDir("laundered");
    laundered.hosted = testKeyTrust();
    const auto launderedResult = laundered.store()->refresh(true);
    EXPECT_FALSE(launderedResult.ok);
    EXPECT_NE(launderedResult.error.find("not authorized"), std::string::npos) << launderedResult.error;
}

TEST(PriceCatalogPolicy, Authorization) {
    config::PricingConfig p;
    using O = pricing::CatalogOrigin;
    EXPECT_FALSE(pricing::catalogOriginAuthorized(p, O::Hosted));
    EXPECT_FALSE(pricing::catalogOriginAuthorized(p, O::Independent));
    p.source_policy = Policy::Sovereign;
    EXPECT_FALSE(pricing::catalogOriginAuthorized(p, O::Hosted));
    EXPECT_TRUE(pricing::catalogOriginAuthorized(p, O::Independent));
    p.source_policy = Policy::SovereignWithCloudFallback;
    EXPECT_TRUE(pricing::catalogOriginAuthorized(p, O::Hosted));
    EXPECT_TRUE(pricing::catalogOriginAuthorized(p, O::Independent));
    p.enabled = false;
    EXPECT_FALSE(pricing::catalogOriginAuthorized(p, O::Hosted));
    EXPECT_FALSE(pricing::catalogOriginAuthorized(p, O::Independent));

    EXPECT_TRUE(pricing::isVaulthallaCloudUrl("https://storage-rates-api.vaulthalla.cloud/"));
    EXPECT_TRUE(pricing::isVaulthallaCloudUrl("HTTPS://Vaulthalla.Cloud:443/v1"));
    EXPECT_FALSE(pricing::isVaulthallaCloudUrl("https://rates.example.com"));
    EXPECT_FALSE(pricing::isVaulthallaCloudUrl("https://notvaulthalla.cloud"));
    EXPECT_FALSE(pricing::isVaulthallaCloudUrl("https://vaulthalla.cloud.example.com"));

    EXPECT_EQ(pricing::parsePricingPolicyChoice("cloud-fallback"), Policy::SovereignWithCloudFallback);
    EXPECT_EQ(pricing::parsePricingPolicyChoice("Sovereign"), Policy::Sovereign);
    EXPECT_FALSE(pricing::parsePricingPolicyChoice("undecided"));
    EXPECT_FALSE(pricing::parsePricingPolicyChoice("off"));
}

// ---- the administrative switch -------------------------------------------------------------------------------------

pricing::PriceBudgetPreflightRequest budgetRequest(const std::string& provider, const bool supported,
                                                   pricing::PriceEstimateReport estimate) {
    pricing::PriceBudgetPreflightRequest request;
    request.vault_id = 1;
    request.provider_key = provider;
    request.provider_supported = supported;
    request.estimate = std::move(estimate);
    return request;
}

struct PricingRegistryGuard {
    config::Config previous = config::Registry::get();
    explicit PricingRegistryGuard(const config::PricingConfig& pricing) {
        auto next = previous;
        next.pricing = pricing;
        config::Registry::set(next);
    }
    ~PricingRegistryGuard() { config::Registry::set(previous); }
};

TEST(PriceCatalogPolicy, TheAdministrativeSwitchStopsEverythingAndBudgetsDoNotFailOpen) {
    Harness h;
    h.cfg.enabled = false;
    h.cache = fixture::copyFixture();
    auto store = h.store();
    pricing::PriceCatalogRefresher refresher;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched);
    EXPECT_EQ(store->refresh(true).requests, 0u);
    const auto lookup = store->getProfile(kB2, true);
    EXPECT_FALSE(lookup.ok) << "a cached catalog is not presented as active pricing";
    EXPECT_NE(lookup.error.find(pricing::kPricingDisabledReason), std::string::npos) << lookup.error;
    EXPECT_TRUE(h.transport->urls.empty());
    EXPECT_TRUE(std::filesystem::exists(h.cache / fixture::fixturePublisherId())) << "kept on disk";
    const auto status = store->status(true);
    EXPECT_TRUE(status.disabled);
    EXPECT_FALSE(status.active);

    auto disabled = h.cfg;
    const PricingRegistryGuard guard(disabled);
    sync::model::S3CostEstimate planned;
    planned.put_requests = 10;
    const auto report = pricing::estimatePlannedS3Sync(b2Upstream(), planned,
                                                       {.mode = pricing::PriceEstimateMode::BudgetConservative},
                                                       fixture::catalogStore().get());
    EXPECT_FALSE(report.available);
    EXPECT_EQ(report.unavailable_reason, pricing::kPricingDisabledReason);

    pricing::PriceBudgetPolicy enforce;
    enforce.scope = pricing::PriceBudgetScope::Global;
    enforce.mode = pricing::PriceBudgetMode::Enforce;
    enforce.max_monthly_cost = "10";
    const auto request = budgetRequest("backblaze-b2", false, report);
    const auto issue = pricing::priceBudgetEstimateIssue(enforce, request);
    ASSERT_TRUE(issue);
    EXPECT_NE(issue->find(pricing::kPricingDisabledReason), std::string::npos) << *issue;
    EXPECT_TRUE(pricing::priceBudgetIssueBlocks(pricing::PriceBudgetMode::Enforce)) << "enforce never fails open";
    EXPECT_FALSE(pricing::priceBudgetIssueBlocks(pricing::PriceBudgetMode::Warn));
    EXPECT_FALSE(pricing::priceBudgetIssueBlocks(pricing::PriceBudgetMode::Report));
}

TEST(PriceCatalogPolicy, BudgetsCannotBeEvaluatedWithoutACurrentEstimate) {
    pricing::PriceBudgetPolicy enforce;
    enforce.scope = pricing::PriceBudgetScope::Vault;
    enforce.mode = pricing::PriceBudgetMode::Enforce;
    enforce.max_run_cost = "1";
    enforce.allow_stale_catalog = false;
    const pricing::PriceProfileTarget target = kB2;
    pricing::ManagedPriceBotStatus notInstalled;
    notInstalled.state = "not_installed";
    for (const auto& reason : {std::string(pricing::kPricingSourceUndecidedReason),
                               pricing::managedPriceBotUnavailableReason(notInstalled)}) {
        const auto request =
            budgetRequest("aws-s3", true, pricing::PriceEstimateReport::unavailable(target, "prices unavailable: " + reason));
        EXPECT_TRUE(pricing::priceBudgetEstimateIssue(enforce, request)) << reason;
    }

    // Stale figures from an authorized catalog: refused unless the policy allows a stale catalog.
    sync::model::S3CostEstimate planned;
    planned.put_requests = 10;
    const auto stale = pricing::estimatePlannedS3Sync(
        awsUpstream(), planned, {.mode = pricing::PriceEstimateMode::BudgetConservative},
        fixture::catalogStoreAt(fixture::copyFixture(), fixture::expiresAt() + 1h).get());
    ASSERT_TRUE(stale.available) << stale.unavailable_reason;
    ASSERT_TRUE(stale.stale);
    const auto request = budgetRequest("aws-s3", true, stale);
    EXPECT_TRUE(pricing::priceBudgetEstimateIssue(enforce, request));
    enforce.allow_stale_catalog = true;
    enforce.max_catalog_age_seconds = 7 * 24 * 3600;
    EXPECT_FALSE(pricing::priceBudgetEstimateIssue(enforce, request));
}

// Every policy requires a verified catalog; there is no opt-out (#565 removed require_verified_catalog). Every catalog the
// server prices from is verified, so an unverified estimate cannot arise today: if one ever did, no policy may pass it.
TEST(PriceCatalogPolicy, EveryPolicyRequiresAVerifiedCatalog) {
    sync::model::S3CostEstimate planned;
    planned.put_requests = 10;
    const auto verified = pricing::estimatePlannedS3Sync(awsUpstream(), planned,
                                                         {.mode = pricing::PriceEstimateMode::BudgetConservative},
                                                         fixture::catalogStore().get());
    ASSERT_TRUE(verified.available) << verified.unavailable_reason;
    ASSERT_TRUE(verified.catalog_verified) << "the store only returns verified catalogs";
    auto unverified = verified;
    unverified.catalog_verified = false;

    for (const auto mode : {pricing::PriceBudgetMode::Enforce, pricing::PriceBudgetMode::Warn,
                            pricing::PriceBudgetMode::Report}) {
        pricing::PriceBudgetPolicy policy;
        policy.scope = pricing::PriceBudgetScope::Vault;
        policy.mode = mode;
        policy.max_run_cost = "1";
        policy.allow_stale_catalog = true;
        EXPECT_FALSE(pricing::priceBudgetEstimateIssue(policy, budgetRequest("aws-s3", true, verified)));
        const auto issue = pricing::priceBudgetEstimateIssue(policy, budgetRequest("aws-s3", true, unverified));
        ASSERT_TRUE(issue) << pricing::toString(mode);
        EXPECT_NE(issue->find("verified pricing catalog is required"), std::string::npos) << *issue;
    }
}

// ---- selection among authorized catalogs ---------------------------------------------------------------------------

TEST(PriceCatalogPolicy, TheFreshestPricesWinNotTheNewestPublication) {
    const auto t = [](const char* s) { return pricing::parsePriceCatalogTime(s); };
    using C = pricing::CatalogFreshness;
    EXPECT_FALSE(pricing::selectFreshestCatalog({}));

    const std::vector<C> byPrices{
        {.publisher_id = "republished", .prices_retrieved_at = t("2026-12-07T00:00:00Z"), .generated_at = t("2026-12-10T00:00:00Z")},
        {.publisher_id = "scraped", .prices_retrieved_at = t("2026-12-09T00:00:00Z"), .generated_at = t("2026-12-09T01:00:00Z")}};
    EXPECT_EQ(pricing::selectFreshestCatalog(byPrices), 1u);

    const std::vector<C> tie{
        {.publisher_id = "a", .prices_retrieved_at = t("2026-12-09T00:00:00Z"), .generated_at = t("2026-12-09T01:00:00Z")},
        {.publisher_id = "b", .prices_retrieved_at = t("2026-12-09T00:00:00Z"), .generated_at = t("2026-12-09T02:00:00Z")}};
    EXPECT_EQ(pricing::selectFreshestCatalog(tie), 1u);

    const std::vector<C> unknown{
        {.publisher_id = "unknown", .prices_retrieved_at = std::nullopt, .generated_at = t("2026-12-10T00:00:00Z")},
        {.publisher_id = "known", .prices_retrieved_at = t("2026-11-01T00:00:00Z"), .generated_at = t("2026-11-01T00:00:00Z")}};
    EXPECT_EQ(pricing::selectFreshestCatalog(unknown), 1u) << "an unknown time loses to any known one";

    const std::vector<C> same{{.publisher_id = "first", .prices_retrieved_at = std::nullopt, .generated_at = std::nullopt},
                              {.publisher_id = "second", .prices_retrieved_at = std::nullopt, .generated_at = std::nullopt}};
    EXPECT_EQ(pricing::selectFreshestCatalog(same), 0u);

    // The fixture's freshness is its oldest provider check (R2's failed check: 2026-12-07T12:00:00Z).
    const auto catalog = pricing::verifyPriceCatalogFiles(fixture::fixtureFiles(), testKeyTrust());
    EXPECT_EQ(catalog.pricesRetrievedAt(), t("2026-12-07T12:00:00Z"));
    EXPECT_EQ(catalog.expiresAt(), fixture::expiresAt());
}

TEST(PriceCatalogPolicy, AStoreUsesTheFreshestAuthorizedCatalog) {
    const test_support::price_signing::TestSigner hostedSigner;
    const test_support::price_signing::TestSigner independentSigner;
    Harness h;
    h.cache = freshDir("two");
    h.hosted = pricing::priceCatalogTrustFromPem({hostedSigner.publicPem()}, "pinned key");
    h.independent = pricing::priceCatalogTrustFromPem({independentSigner.publicPem()}, "configured key");
    // Same prices (same retrieved_at), the independent one published later: it wins the tie.
    pricing::writePriceCatalogCache(h.cache, pricing::priceKeyId(hostedSigner.publicPem()),
                                    resigned(hostedSigner, "2026-12-09T12:30:00Z"));
    pricing::writePriceCatalogCache(h.cache, pricing::priceKeyId(independentSigner.publicPem()),
                                    resigned(independentSigner, "2026-12-09T13:30:00Z", "20261209T130000Z"));
    auto store = h.store();
    EXPECT_EQ(store->activeGeneratedAt(), "2026-12-09T13:30:00Z");
    const auto status = store->status(true);
    ASSERT_TRUE(status.active);
    EXPECT_EQ(status.active->origin, pricing::CatalogOrigin::Independent);
    EXPECT_EQ(status.cached.size(), 2u);
}

// ---- pinned and configured keys ------------------------------------------------------------------------------------

TEST(PriceCatalog, AnEmptyPinnedSetFailsClosed) {
    const auto trust = pricing::pinnedPriceCatalogTrust({});
    EXPECT_FALSE(trust.usable());
    EXPECT_NE(trust.error.find("pins no price catalog signing key"), std::string::npos) << trust.error;

    Harness h;
    h.hosted = trust;
    auto store = h.store();
    const auto result = store->refresh(true);
    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.requests, 0u) << "nothing that could not be verified is fetched";
    EXPECT_TRUE(h.transport->urls.empty());
    const auto lookup = store->getProfile(kB2);
    EXPECT_FALSE(lookup.ok);
    EXPECT_NE(lookup.error.find("pins no price catalog signing key"), std::string::npos) << lookup.error;
}

TEST(PriceCatalog, AConfiguredKeyReplacesThePinnedSet) {
    config::StorageRatesApiConfig cfg;
    cfg.signature_public_key_path = fixture::fixtureDir() / "public-key.pem";
    const std::vector<std::string_view> pinned{"MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
    const auto trust = pricing::priceCatalogTrustFor(cfg, pinned);
    ASSERT_TRUE(trust.usable());
    ASSERT_EQ(trust.keys_pem.size(), 1u);
    EXPECT_EQ(trust.keys_pem.front(), readFile(*cfg.signature_public_key_path));
    EXPECT_EQ(trust.key_ids.front(), fixture::fixturePublisherId());
    EXPECT_EQ(trust.origin, "configured key " + cfg.signature_public_key_path->string());
    EXPECT_EQ(pricing::remoteSourceOrigin(cfg), pricing::CatalogOrigin::Independent);

    cfg.signature_public_key_path = "/nonexistent/price-key.pem";
    const auto unreadable = pricing::priceCatalogTrustFor(cfg, pinned);
    EXPECT_FALSE(unreadable.usable()) << "an unreadable configured key never falls back to the pinned set";

    cfg.signature_public_key_path.reset();
    const auto hosted = pricing::priceCatalogTrustFor(cfg, pinned);
    ASSERT_EQ(hosted.keys_pem.size(), 1u);
    EXPECT_TRUE(hosted.keys_pem.front().starts_with("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA"));
    EXPECT_EQ(pricing::remoteSourceOrigin(cfg), pricing::CatalogOrigin::Hosted);
    EXPECT_EQ(pricing::priceKeyId("not a key"), "");
}

TEST(PriceCatalog, ProfileKeysAreValidOnlyForTheirSignedGeneration) {
    const test_support::price_signing::TestSigner issuer, first, second;
    const auto trust = pricing::priceCatalogTrustFromPem({issuer.publicPem()}, "publisher");
    auto files = resigned(first);
    auto& bytes = files.at("manifest.json");
    auto manifest = nlohmann::json::parse(bytes);
    const auto authorize = [&](const std::string& pem) {
        manifest["profile_signing_key"] = pem;
        bytes = manifest.dump();
        files["manifest.json.sig"] = issuer.sign(bytes);
    };
    authorize(first.publicPem());
    EXPECT_EQ(pricing::verifyPriceCatalogFiles(files, trust).publisher_id, pricing::priceKeyId(issuer.publicPem()));
    authorize(second.publicPem());
    EXPECT_THROW((void)pricing::verifyPriceCatalogFiles(files, trust), std::runtime_error);
    authorize("invalid");
    EXPECT_THROW((void)pricing::verifyPriceCatalogFiles(files, trust), std::runtime_error);
    files = resigned(second);
    manifest = nlohmann::json::parse(files.at("manifest.json"));
    manifest["profile_signing_key"] = second.publicPem();
    files["manifest.json"] = manifest.dump();
    files["manifest.json.sig"] = issuer.sign(files.at("manifest.json"));
    EXPECT_EQ(pricing::verifyPriceCatalogFiles(files, trust).publisher_id, pricing::priceKeyId(issuer.publicPem()));
    files["manifest.json.sig"] = second.sign(files.at("manifest.json"));
    EXPECT_THROW((void)pricing::verifyPriceCatalogFiles(files, trust), std::runtime_error);
}

TEST(PriceCatalogPinnedKeys, TheShippedSetIsNotEmpty) {
    EXPECT_TRUE(pricing::pinnedPriceCatalogTrust().usable())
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

    const auto trust = pricing::priceCatalogTrustFor(config::StorageRatesApiConfig{});
    std::string error;
    EXPECT_TRUE(pricing::verifyPriceArtifact(trust, manifest, signature, error)) << error;
    const auto keyId = pricing::verifyPriceArtifactKey(trust, manifest, signature, error);
    ASSERT_TRUE(keyId);
    EXPECT_TRUE(pricing::pinnedPriceCatalogTrust().hasKey(*keyId));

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

    const auto status = store->status(true);
    EXPECT_EQ(status.state, "stale");
    EXPECT_EQ(status.reason, "the price catalog expired at 2026-12-12T12:30:00Z");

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

    const auto status = store->status(true);
    EXPECT_EQ(status.state, "current");
    const auto it = std::ranges::find(status.providers, std::string("cloudflare-r2"), &pricing::PriceProviderStatus::provider);
    ASSERT_NE(it, status.providers.end());
    EXPECT_TRUE(it->last_check_failed);
    EXPECT_EQ(it->confirmed_at, "2026-12-07T12:00:00Z");
    EXPECT_EQ(it->failing_since, "2026-12-08T12:00:00Z");
}

TEST(PriceCatalog, ReadsOnlyUtcCatalogTimes) {
    EXPECT_FALSE(pricing::parsePriceCatalogTime("2026-12-12T12:30:00").has_value());
    EXPECT_FALSE(pricing::parsePriceCatalogTime("").has_value());
    EXPECT_FALSE(pricing::parsePriceCatalogTime("2026-13-12T12:30:00Z").has_value());
    EXPECT_EQ(pricing::parsePriceCatalogTime("2026-12-12T12:30:00Z"), fixture::expiresAt());
}

// ---- when ----------------------------------------------------------------------------------------------------------

TEST(PriceCatalog, ALookupNeverFetches) {
    Harness h;
    auto store = h.store();
    int woken = 0;
    store->setWakeHook([&] { ++woken; });
    const auto miss = store->getProfile(kR2);
    EXPECT_FALSE(miss.ok);
    EXPECT_NE(miss.error.find("being fetched in the background"), std::string::npos) << miss.error;
    EXPECT_TRUE(h.transport->urls.empty()) << "a lookup never waits on the network";
    EXPECT_EQ(woken, 1);

    pricing::PriceCatalogRefresher refresher;
    ASSERT_TRUE(refresher.tick(*store, true, *h.now).ok);
    // refreshSoon (vh vault sync dry-run --refresh-pricing) asks for a fetch and answers from the cache.
    EXPECT_TRUE(store->getProfile(kR2, /*refreshSoon=*/true).ok);
    EXPECT_EQ(woken, 2);
    EXPECT_TRUE(refresher.tick(*store, true, *h.now).fetched) << "asked for, though not due";
}

TEST(PriceCatalog, RefreshFollowsAgeAndExpiryAndBacksOffOnFailure) {
    Harness h;
    auto store = h.store();
    const pricing::PriceRefreshPolicy policy;  // 24 h interval, 12 h expiry margin, 5 min doubling to 6 h
    pricing::PriceCatalogRefresher refresher(policy);
    const auto published = fixture::publishedAt();

    auto tick = refresher.tick(*store, true, *h.now);
    ASSERT_TRUE(tick.fetched && tick.ok) << tick.error;
    EXPECT_EQ(tick.requests, 1u);
    EXPECT_EQ(tick.next, std::min(*h.now + policy.idle_poll, published + 24h));
    EXPECT_EQ(store->refreshDueAt(policy.interval, policy.expiry_margin), published + 24h);

    h.transport->urls.clear();
    *h.now = published + 23h;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched);
    EXPECT_TRUE(h.transport->urls.empty());

    // Due, but the source has not republished: the same catalog comes back, so it backs off 5, 10, 20 min ...
    *h.now = published + 24h;
    tick = refresher.tick(*store, true, *h.now);
    EXPECT_TRUE(tick.fetched && tick.ok);
    EXPECT_EQ(tick.next, *h.now + 5min);
    *h.now += 4min;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now).fetched);
    *h.now += 1min;
    tick = refresher.tick(*store, true, *h.now);
    EXPECT_TRUE(tick.fetched);
    EXPECT_EQ(tick.next, *h.now + 10min);

    h.transport->down = true;
    std::vector<std::chrono::minutes> gaps;
    auto lastAttempt = *h.now;
    for (int passes = 0; gaps.size() < 8 && passes < 500; ++passes) {
        *h.now = tick.next;
        tick = refresher.tick(*store, true, *h.now);
        if (!tick.fetched) continue;
        EXPECT_FALSE(tick.ok);
        gaps.push_back(std::chrono::duration_cast<std::chrono::minutes>(*h.now - lastAttempt));
        lastAttempt = *h.now;
    }
    EXPECT_EQ(gaps, (std::vector<std::chrono::minutes>{10min, 20min, 40min, 80min, 160min, 320min, 360min, 360min}));
    *h.now = fixture::expiresAt() + 1h;
    const auto during = store->getProfile(kB2);
    ASSERT_TRUE(during.ok) << "the last good catalog is kept";
    EXPECT_TRUE(during.stale);

    h.transport->down = false;
    tick = refresher.tick(*store, true, *h.now);
    EXPECT_TRUE(tick.fetched && tick.ok) << tick.error;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now + 1min).fetched);
}

TEST(PriceCatalog, RefreshIsDueNearExpiryEvenWhenRecent) {
    Harness h;
    auto store = h.store();
    EXPECT_EQ(store->refreshDueAt(24h, 12h), pricing::PriceTime::min()) << "nothing cached: due";
    ASSERT_TRUE(store->refresh(true).ok);
    EXPECT_EQ(store->refreshDueAt(std::chrono::hours(100), std::chrono::hours(12)), fixture::expiresAt() - 12h);
    const pricing::PriceProfileTarget unknown{.provider = "nowhere", .region = "global", .storage_class = "standard"};
    EXPECT_NE(store->getProfile(unknown).error.find("not found in catalog"), std::string::npos);
}

TEST(PriceCatalog, AFailedSourceFallsBackToAMirrorOfTheSameBundle) {
    Harness h;
    h.cfg.storage_rates_api.base_url = "https://primary.test";
    h.cfg.storage_rates_api.fallback_artifact_base_urls = {"https://rates.test/"};
    auto store = h.store();
    const auto result = store->refresh(true);
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.source, "fallback");
    EXPECT_EQ(h.transport->urls, (std::vector<std::string>{"https://primary.test/v1/catalog.bundle.json", kBundleUrl}));
    EXPECT_EQ(result.requests, 2u);
}

// ---- configuration -------------------------------------------------------------------------------------------------

TEST(PriceCatalogConfig, SourcePolicyRoundTripsAndUnsetIsUndecided) {
    config::PricingConfig p;
    EXPECT_EQ(p.source_policy, Policy::Undecided);
    auto j = nlohmann::json(p);
    EXPECT_TRUE(j.at("source_policy").is_null());
    EXPECT_FALSE(j.at("storage_rates_api").contains("fetch_enabled"));
    EXPECT_FALSE(j.at("storage_rates_api").at("remote_refresh_enabled").get<bool>()) << "undecided contacts nothing";

    j["source_policy"] = "sovereign_with_cloud_fallback";
    auto back = j.get<config::PricingConfig>();
    EXPECT_EQ(back.source_policy, Policy::SovereignWithCloudFallback);
    EXPECT_TRUE(nlohmann::json(back).at("storage_rates_api").at("remote_refresh_enabled").get<bool>());
    back.source_policy = Policy::Sovereign;
    EXPECT_FALSE(nlohmann::json(back).at("storage_rates_api").at("remote_refresh_enabled").get<bool>())
        << "Full Sovereignty never contacts the hosted source";

    // A settings update without the key leaves it unchanged; null resets it to undecided.
    config::PricingConfig current;
    current.source_policy = Policy::Sovereign;
    nlohmann::json{{"enabled", true}}.get_to(current);
    EXPECT_EQ(current.source_policy, Policy::Sovereign);
    nlohmann::json{{"source_policy", nullptr}}.get_to(current);
    EXPECT_EQ(current.source_policy, Policy::Undecided);
    EXPECT_THROW(nlohmann::json({{"source_policy", "off"}}).get<config::PricingConfig>(), std::invalid_argument);

    // config.yaml: unset or empty is undecided; the two choices round-trip.
    EXPECT_EQ(YAML::Load("enabled: true").as<config::PricingConfig>().source_policy, Policy::Undecided);
    EXPECT_EQ(YAML::Load("source_policy:").as<config::PricingConfig>().source_policy, Policy::Undecided);
    EXPECT_EQ(YAML::Load("source_policy: sovereign").as<config::PricingConfig>().source_policy, Policy::Sovereign);
    EXPECT_THROW((void)YAML::Load("source_policy: maybe").as<config::PricingConfig>(), std::exception);
    config::PricingConfig yamlBack;
    yamlBack.source_policy = Policy::SovereignWithCloudFallback;
    const auto node = YAML::convert<config::PricingConfig>::encode(yamlBack);
    EXPECT_EQ(node.as<config::PricingConfig>().source_policy, Policy::SovereignWithCloudFallback);
    EXPECT_TRUE(YAML::convert<config::PricingConfig>::encode(config::PricingConfig{})["source_policy"].IsNull());
}

// ---- the health finding --------------------------------------------------------------------------------------------

TEST(PriceCatalogHealth, TheSourceFindingIsRaisedAndCleared) {
    config::PricingConfig p;
    EXPECT_TRUE(pricing::pricingSourceDecisionNeeded(p, true));
    EXPECT_FALSE(pricing::pricingSourceDecisionNeeded(p, false)) << "no S3 upstream: nothing to decide yet";

    stats::model::DashboardCardSummary raised;
    raised.severity = "healthy";
    stats::model::addPricingSourceFinding(raised, pricing::pricingSourceDecisionNeeded(p, true));
    ASSERT_EQ(raised.warnings.size(), 1u);
    EXPECT_EQ(raised.warnings[0].code, "system.pricing.source_undecided");
    EXPECT_EQ(raised.severity, "warning");

    for (const auto& decided : {Policy::Sovereign, Policy::SovereignWithCloudFallback}) {
        p.source_policy = decided;
        stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        stats::model::addPricingSourceFinding(card, pricing::pricingSourceDecisionNeeded(p, true));
        EXPECT_TRUE(card.warnings.empty()) << "cleared once a source is chosen";
        EXPECT_EQ(card.severity, "healthy");
    }
    p.source_policy = Policy::Undecided;
    p.enabled = false;
    EXPECT_FALSE(pricing::pricingSourceDecisionNeeded(p, true)) << "cleared by the administrative switch";
}

// ---- ws and CLI payloads -------------------------------------------------------------------------------------------

TEST(PriceCatalogPayloads, SourceAndStatusJson) {
    const auto undecided = ops::pricing::toJson(ops::pricing::SourceSetting{});
    EXPECT_EQ(undecided.at("policy"), "undecided");
    EXPECT_EQ(undecided.at("label"), "Not chosen");
    EXPECT_FALSE(undecided.at("decided").get<bool>());
    EXPECT_FALSE(undecided.at("disabled").get<bool>());
    const auto sovereign = ops::pricing::toJson(ops::pricing::SourceSetting{.policy = Policy::Sovereign});
    EXPECT_EQ(sovereign.at("policy"), "sovereign");
    EXPECT_EQ(sovereign.at("label"), "Full Sovereignty");
    EXPECT_EQ(ops::pricing::policyChoice("cloud-fallback"), Policy::SovereignWithCloudFallback);
    EXPECT_THROW((void)ops::pricing::policyChoice("undecided"), ops::Invalid);

    auto store = fixture::catalogStore();
    const auto json = ops::pricing::toJson(store->status(true));
    EXPECT_EQ(json.at("policy"), "sovereign");
    EXPECT_EQ(json.at("state"), "current");
    EXPECT_TRUE(json.at("reason").is_null());
    EXPECT_FALSE(json.at("acquisition").at("active").get<bool>()) << "the fixture store has no transport";
    EXPECT_EQ(json.at("acquisition").at("source_origin"), "independent");
    const auto& active = json.at("active_catalog");
    EXPECT_EQ(active.at("publisher_id"), fixture::fixturePublisherId());
    EXPECT_EQ(active.at("origin"), "independent");
    EXPECT_EQ(active.at("generated_at"), "2026-12-09T12:30:00Z");
    EXPECT_EQ(active.at("expires_at"), "2026-12-12T12:30:00Z");
    EXPECT_TRUE(active.at("active").get<bool>());
    EXPECT_EQ(json.at("cached_catalogs").size(), 1u);
    EXPECT_FALSE(json.at("providers").empty());

    const auto empty = ops::pricing::toJson(fixture::emptyCatalogStore()->status(false));
    EXPECT_EQ(empty.at("state"), "unavailable");
    EXPECT_TRUE(empty.at("active_catalog").is_null());
    EXPECT_TRUE(empty.at("reason").is_string());
}

// ---- the node's own price bot (#547 change 4) -----------------------------------------------------------------------

// The fixture re-signed by `signer` (playing the node publisher key) as the bundle the node's price bot would publish.
std::string ownBundle(const test_support::price_signing::TestSigner& signer,
                      const std::string& generatedAt = "2026-12-09T12:30:00Z",
                      const std::string& catalogVersion = "20261209T120000Z") {
    return pricing::packPriceCatalogBundle(resigned(signer, generatedAt, catalogVersion));
}

TEST(PriceCatalogOwnBot, ItsReleaseIsVerifiedUnderTheNodeKeyAndUsedUnderFullSovereignty) {
    const test_support::price_signing::TestSigner node;
    Harness h;
    h.cfg.source_policy = Policy::Sovereign;
    h.own = pricing::priceCatalogTrustFromPem({node.publicPem()}, "node publisher key");
    h.bot->state = "running";
    h.bot->health_status = "ok";
    auto store = h.store();

    const auto result = store->acceptOwnCatalog(ownBundle(node));
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_TRUE(result.changed);
    EXPECT_EQ(result.catalog.origin, pricing::CatalogOrigin::Independent);
    EXPECT_EQ(result.catalog.publisher_id, pricing::priceKeyId(node.publicPem()));
    const auto lookup = store->getProfile(kB2);
    ASSERT_TRUE(lookup.ok) << lookup.error;
    EXPECT_EQ(lookup.source, "price-bot");
    EXPECT_TRUE(h.transport->urls.empty()) << "Full Sovereignty never fetches the hosted catalog";
    EXPECT_EQ(store->status(true).state, "current");
    EXPECT_TRUE(store->acceptOwnCatalog(ownBundle(node)).ok) << "the same release again changes nothing";
    EXPECT_FALSE(store->acceptOwnCatalog(ownBundle(node)).changed);

    // Cached like a fetched catalog (the bundle's exact bytes), and verified again under the node key after a restart.
    const auto bundlePath = store->cachedBundlePath(result.catalog.publisher_id);
    ASSERT_TRUE(bundlePath);
    EXPECT_EQ(readFile(*bundlePath), ownBundle(node));
    const auto restarted = h.store()->getProfile(kB2);
    ASSERT_TRUE(restarted.ok) << restarted.error;
    EXPECT_EQ(restarted.source, "disk-cache");
    Harness noKey = h;
    noKey.own = {};
    EXPECT_FALSE(noKey.store()->getProfile(kB2).ok) << "nothing verifies without the key";

    // Rollback refused; another key refused; a malformed bundle refused; the cached catalog stays.
    const auto older = store->acceptOwnCatalog(ownBundle(node, "2026-12-08T12:30:00Z", "20261208T120000Z"));
    EXPECT_FALSE(older.ok);
    EXPECT_NE(older.error.find("refused an older catalog"), std::string::npos) << older.error;
    const test_support::price_signing::TestSigner stranger;
    EXPECT_FALSE(store->acceptOwnCatalog(ownBundle(stranger)).ok);
    EXPECT_FALSE(store->acceptOwnCatalog(fixtureBundle()).ok) << "the hosted key is not the node key";
    EXPECT_FALSE(store->acceptOwnCatalog("{\"files\":{}}").ok);
    EXPECT_TRUE(store->getProfile(kB2).ok);
    const auto newer = store->acceptOwnCatalog(ownBundle(node, "2026-12-10T12:30:00Z", "20261210T120000Z"));
    ASSERT_TRUE(newer.ok) << newer.error;
    EXPECT_TRUE(newer.changed);
}

TEST(PriceCatalogOwnBot, NothingIsStoredOrUsedWhilePricingIsOffOrUndecided) {
    const test_support::price_signing::TestSigner node;
    for (const bool disabled : {true, false}) {
        Harness h;
        h.own = pricing::priceCatalogTrustFromPem({node.publicPem()}, "node publisher key");
        if (disabled) h.cfg.enabled = false;
        else h.cfg.source_policy = Policy::Undecided;
        const auto result = h.store()->acceptOwnCatalog(ownBundle(node));
        EXPECT_FALSE(result.ok);
        EXPECT_NE(result.error.find(disabled ? pricing::kPricingDisabledReason : pricing::kPricingSourceUndecidedReason),
                  std::string::npos)
            << result.error;
        EXPECT_FALSE(std::filesystem::exists(h.cache / pricing::priceKeyId(node.publicPem())));
    }
}

TEST(PriceCatalogOwnBot, CloudFallbackFetchesTheHostedCatalogOnlyWhileTheOwnSourceCannotServe) {
    const test_support::price_signing::TestSigner node;
    Harness h;  // Cloud Fallback, the hosted source configured
    h.own = pricing::priceCatalogTrustFromPem({node.publicPem()}, "node publisher key");
    h.bot->state = "running";
    h.bot->health_status = "ok";
    auto store = h.store();

    // No catalog of its own yet: the hosted catalog is fetched.
    EXPECT_FALSE(store->acquisitionBlocked(true));
    ASSERT_TRUE(store->refresh(true).ok);
    EXPECT_EQ(h.transport->urls.size(), 1u);

    // A current catalog of its own and a working price bot: the hosted catalog is not fetched.
    ASSERT_TRUE(store->acceptOwnCatalog(ownBundle(node, "2026-12-09T13:30:00Z", "20261209T130000Z")).ok);
    const auto blocked = store->acquisitionBlocked(true);
    ASSERT_TRUE(blocked);
    EXPECT_NE(blocked->find("fetched only while it cannot"), std::string::npos) << *blocked;
    pricing::PriceCatalogRefresher refresher;
    EXPECT_FALSE(refresher.tick(*store, true, *h.now + 30h).fetched);
    EXPECT_EQ(h.transport->urls.size(), 1u);
    EXPECT_TRUE(store->getProfile(kB2).ok);

    // The price bot fails (backing off, refused, not installed, or its cycle failing): the hosted catalog again.
    for (const auto* state : {"backing_off", "refused", "not_installed"}) {
        h.bot->state = state;
        EXPECT_FALSE(store->acquisitionBlocked(true)) << state;
    }
    h.bot->state = "running";
    h.bot->health_status = "failing";
    EXPECT_FALSE(store->acquisitionBlocked(true));
    h.bot->health_status = "ok";

    // Its own catalog has expired: the hosted catalog again.
    *h.now = fixture::expiresAt() + 2h;
    EXPECT_FALSE(store->acquisitionBlocked(true));
}

}  // namespace vh::test_price_catalog
