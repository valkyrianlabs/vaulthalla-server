// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Linked servers (design/peers/link.md) through the real device listener over TLS 1.3: this process is server B (the
// window's side, the accepting end); the test client is server A, speaking the peer wire with its own key. Covers the
// pairing transcript end to end (window, request, confirm, number matching, the brokered expect_spki check), the Peer
// session a linked key gets and what it may run (invariant 1), keys that are a device's or a server's and never both
// (invariant 2), the dialling end's pin (invariant 5, the link service against this listener), nothing dialled and
// no peer key accepted without rows (invariant 6), unlinking closing the link and refusing the key (invariant 7),
// a rotation announcement and the announced key taking over, and the switch turned off. The two-daemon half (A's own
// side, reconnecting after a restart) is the Tier B drill `vhh drill peers` (tools/harness/vhh/drill_peers.py).

#include "../helpers/db_suite.hpp"
#include "../helpers/device_client.hpp"
#include "../helpers/identities.hpp"
#include "../helpers/price_signing.hpp"
#include "../helpers/recovery_pricing.hpp"
#include "audit/Trail.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Manager.hpp"
#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/rbac/role/Admin.hpp"
#include "device/Crypto.hpp"
#include "device/Pairing.hpp"
#include "device/Peer.hpp"
#include "device/ServerIdentity.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "ops/Mirrors.hpp"
#include "ops/Peers.hpp"
#include "peer/Crypto.hpp"
#include "peer/Keys.hpp"
#include "peer/Links.hpp"
#include "peer/Pairing.hpp"
#include "peer/PriceArtifact.hpp"
#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/device/Tls.hpp"
#include "protocols/ws/Client.hpp"
#include "protocols/ws/ConnectionLifecycleManager.hpp"
#include "protocols/ws/Handler.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/TlsTransport.hpp"
#include "protocols/ws/handler/Devices.hpp"
#include "protocols/ws/handler/Peers.hpp"
#include "runtime/Deps.hpp"
#include "runtime/Manager.hpp"
#include "storage/s3/curl/helpers.hpp"

#include <paths.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <optional>
#include <string>
#include <thread>

namespace vh::test_peer_link_db {

using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using vh::test::device::Client;
using vh::test::device::ClientIdentity;
namespace dc = vh::device::crypto;
namespace pc = vh::peer::crypto;
namespace handler = protocols::ws::handler;
using namespace std::chrono_literals;

std::string replyCode(const std::optional<json>& reply) {
    if (!reply || !reply->contains("data") || !reply->at("data").is_object()) return "";
    return reply->at("data").value("code", "");
}

bool isOk(const std::optional<json>& reply) { return reply && reply->value("status", "") == "OK"; }

std::string tag() {
    static std::atomic<unsigned> n{0};
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 100000) + "p" +
           std::to_string(n.fetch_add(1));
}

// Server A's card as the test client presents it.
vh::peer::Card cardOf(const std::string& nodeId) {
    vh::peer::Card c;
    c.node_id = nodeId;
    c.name = "server-a";
    vh::peer::Key32 k{};
    k.fill(0x5a);
    c.attest_public_keys = {k};
    k.fill(0x5b);
    c.wrap_public_key = k;
    c.product_version = "1.27.0";
    return c;
}

class PeerLinkDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<boost::asio::io_context> ioc;
    inline static std::vector<std::thread> threads;
    inline static std::shared_ptr<protocols::device::Listener> listener;
    inline static std::shared_ptr<const vh::device::ServerIdentity> server;
    inline static uint16_t port = 0;
    inline static UserPtr super;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("peer_link")) return;
        server = vh::device::ServerIdentity::generate();
        vh::device::setCurrentServerIdentity(server);
        ioc = std::make_shared<boost::asio::io_context>();
        auto router = std::make_shared<protocols::ws::Router>();
        protocols::ws::Handler::registerAllHandlers(router);
        listener = std::make_shared<protocols::device::Listener>(*ioc, protocols::device::makeServerContext(*server),
                                                                 router, 64);
        listener->listen({boost::asio::ip::make_address("127.0.0.1"), 0});
        port = listener->localEndpoint().port();
        auto guard = std::make_shared<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>>(
            boost::asio::make_work_guard(*ioc));
        for (int i = 0; i < 2; ++i) threads.emplace_back([guard] { ioc->run(); });
        super = test::identities::createUser("pl_super_" + tag(), db::query::rbac::role::Admin::get("super_admin"),
                                             "pl_super_" + tag() + "@vaulthalla.test");
        protocols::device::endpoints::clearNodeIdForTesting();
    }

    static void TearDownTestSuite() {
        if (skipTests) return;
        if (const auto links = vh::peer::linkService()) (void)links->disconnectAll();
        listener->close();
        protocols::device::closeAllDeviceListenerSessions();
        std::this_thread::sleep_for(200ms);
        ioc->stop();
        for (auto& t : threads) t.join();
        threads.clear();
        listener.reset();
        (void)runtime::Deps::releaseSessions();
        ioc.reset();
        vh::device::setCurrentServerIdentity(nullptr);
        tearDownDbSuite();
    }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        vh::device::Pairing::instance().resetForTesting();
        vh::peer::Pairing::instance().resetForTesting();
    }

    static std::shared_ptr<protocols::ws::Session> console(const UserPtr& user) {
        auto s = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        s->user = user;
        return s;
    }

    // The daemon's side of the client's connection with key `key`: a Peer session (peer) or another mode.
    static std::shared_ptr<protocols::ws::Session> serverSession(const ClientIdentity& key, const bool peer) {
        for (int i = 0; i < 100; ++i) {
            for (const auto& [_, s] : runtime::Deps::get().sessionManager->getActive()) {
                if (!s || s->closing()) continue;
                if (peer && s->isPeerSession() && s->peerPrincipal() && s->peerPrincipal()->spki_hex == key.deviceId())
                    return s;
                if (!peer && s->devicePeer() && s->devicePeer()->spkiHex == key.deviceId()) return s;
            }
            std::this_thread::sleep_for(20ms);
        }
        return nullptr;
    }

    struct Linked {
        vh::peer::Record row;
        std::string nodeA;
    };

    // A full-access device session of the super admin's, connected directly (Vaulthalla Desktop), or relayed.
    static std::shared_ptr<protocols::ws::Session> desktopSession(const bool relayed = false) {
        auto p = std::make_shared<vh::device::Peer>();
        p->spki.fill(relayed ? 0x31 : 0x32);
        p->spkiHex = dc::toHex(p->spki);
        p->address = "10.0.0.7";
        p->deviceRowId = 9;
        p->relayed = relayed;
        return protocols::ws::Session::devicePrincipal(std::move(p), super, [] {});
    }

    // The peer.link audit event's details for the row `peerId` wrote here.
    static json linkAudit(const uint32_t peerId) {
        EXPECT_TRUE(audit::Trail::instance()->flushNow());
        return db::Transactions::exec("peer link audit", [&](pqxx::work& txn) {
            for (const auto& r : txn.exec("SELECT details FROM audit_event WHERE action = 'peer.link' ORDER BY seq DESC")) {
                auto d = json::parse(r[0].as<std::string>());
                if (d.value("peer", 0u) == peerId) return d;
            }
            return json();
        });
    }

    // Server A (the client, key `a`) links with this server through the listener; `expect` is the brokered check, and
    // `via` the session that approves (the console's by default; a device session is Desktop's channel).
    static Linked link(const ClientIdentity& a, const std::optional<std::string>& expect = std::nullopt,
                       const std::shared_ptr<protocols::ws::Session>& via = nullptr,
                       const std::string& trust = "full", const std::string& existing = {}) {
        const auto opened = handler::Peers::pairingOpen(console(super));
        EXPECT_EQ(opened.at("spki_sha256"), server->spkiHex());
        Client client(port, a);
        EXPECT_TRUE(client.connect(existing.empty() ? "/ws" : "/ws/peer-upgrade"));
        const auto nodeA = existing.empty() ? "node-a-" + tag() : existing;
        const auto cardA = cardOf(nodeA);
        const auto nonceA = dc::randomNonce();
        const auto request = client.call("peer.pair.request",
                                         {{"card", vh::peer::toJson(cardA)}, {"trust", trust},
                                          {"commitment", dc::toHex(pc::commitment(a.publicKey().spkiSha256, nonceA))}});
        EXPECT_TRUE(isOk(request)) << (request ? request->dump() : "no reply");
        const auto receipt = request->at("data");
        EXPECT_EQ(receipt.at("trust"), trust);
        const auto cardB = vh::peer::cardFromJson(receipt.at("card"));
        EXPECT_EQ(cardB.node_id, db::query::device::Devices::nodeId());
        EXPECT_EQ(cardB.wrap_public_key, vh::peer::keys::wrapPublicKey()) << "the wrap key the window created";
        const auto requestId = receipt.at("request_id").get<std::string>();
        EXPECT_TRUE(isOk(client.call("peer.pair.confirm",
                                     {{"request_id", requestId}, {"nonce_a", dc::toHex(nonceA)}})));
        // A's code, computed as A does: B's key from the handshake, both nonces, both cards.
        const auto code = pc::sasCode(pc::sasDigest(client.serverKey()->spkiSha256, a.publicKey().spkiSha256, nonceA,
                                                    *dc::hashFromHex(receipt.at("nonce_b").get<std::string>()),
                                                    pc::cardHash(cardA), pc::cardHash(cardB)));
        const auto pending = handler::Peers::pairingPending(console(super));
        EXPECT_EQ(pending.at("requests").size(), 1u);
        const auto& choices = pending.at("requests").at(0).at("code_choices");
        EXPECT_EQ(std::ranges::count(choices, json(code)), 1);
        json payload{{"request_id", requestId}, {"code", code}};
        EXPECT_EQ(pending.at("requests").at(0).at("trust"), trust);
        if (trust != "full") {
            EXPECT_THROW((void)handler::Peers::pairingApprove(payload, console(super)), ops::Invalid);
        }
        payload["trust"] = trust;
        if (expect) payload["expect_spki"] = *expect;
        std::optional<auth::stepup::Scope> scope;
        if (via) scope.emplace(via);
        const auto approved = handler::Peers::pairingApprove(payload, via ? via : console(super));
        scope.reset();
        const auto status = client.call("peer.pair.status", {{"request_id", requestId}});
        EXPECT_EQ(status->at("data").value("state", ""), "approved");
        return {*db::query::peer::Peers::byId(approved.at("peer").at("id").get<uint32_t>()), nodeA};
    }

    static json helloFrom(const std::string& nodeA) {
        return {{"node_id", nodeA}, {"name", "server-a"}, {"peer_protocol", 1}, {"product_version", "1.27.0"}};
    }
};

// Invariant 6: no rows, nothing dials and no key is a peer's. Linked servers ship on: a server that has linked nothing
// does nothing for them (Peers::anyRecorded keeps the link service, the follower and the starter idle).
TEST_F(PeerLinkDbTest, WithoutLinkedServersNothingDialsAndNoKeyIsAPeer) {
    db::Transactions::exec("peer.reset", [](pqxx::work& txn) { txn.exec("DELETE FROM peer"); });
    db::query::peer::Peers::forgetRecordedForTesting();
    EXPECT_FALSE(db::query::peer::Peers::anyRecorded()) << "no row: nothing was ever linked";
    const auto links = vh::peer::linkService();
    ASSERT_TRUE(links);
    const auto before = links->dialsStarted();
    links->wake();
    links->tickForTesting();
    links->tickForTesting();
    EXPECT_EQ(links->dialsStarted(), before) << "no peer rows: nothing dials";
    const ClientIdentity stranger;
    const auto auth = vh::device::authorize(stranger.publicKey(), "127.0.0.1");
    EXPECT_FALSE(auth.linked);
    EXPECT_FALSE(auth.user);
    Client client(port, stranger);
    ASSERT_TRUE(client.connect());
    EXPECT_EQ(replyCode(client.call("peer.ping")), "device_unknown") << "a pairing-only connection";
    EXPECT_FALSE(db::query::peer::Peers::anyRecorded());

    // The first link says so at once, without waiting for the next probe.
    const ClientIdentity a;
    const auto linked = link(a);
    EXPECT_TRUE(db::query::peer::Peers::anyRecorded());
    (void)ops::peers::unlink(super, std::to_string(linked.row.id));
    EXPECT_TRUE(db::query::peer::Peers::anyRecorded()) << "an unlinked server stays recorded";
}

TEST_F(PeerLinkDbTest, OnlyTheLoadedLocalPublicPriceKeyIsPrinted) {
    namespace pricing = storage::s3::pricing;
    struct Restore {
        pricing::PriceCatalogTrust saved = pricing::nodePublisherTrust();
        ~Restore() { pricing::setNodePublisherTrust(saved); }
    } restore;
    pricing::setNodePublisherTrust({});
    EXPECT_THROW((void)ops::peers::pricePublisherKey(super), ops::NotFound);
    const auto key = pricing::NodePublisherKey::fromSeed(pricing::NodePublisherKey::generateSeed().bytes());
    pricing::setNodePublisherTrust(key->trust());
    EXPECT_THROW((void)ops::peers::pricePublisherKey(nullptr), ops::Denied);
    EXPECT_EQ(ops::peers::pricePublisherKey(super), key->publicPem());
}

TEST_F(PeerLinkDbTest, ApiPairingAndPinnedUpgradeRequireMatchingTrust) {
    const ClientIdentity a;
    Client stranger(port, a);
    EXPECT_FALSE(stranger.connect("/ws/peer-upgrade"));
    const auto linked = link(a, std::nullopt, nullptr, "api");
    const auto ref = std::to_string(linked.row.id);
    ASSERT_TRUE(linked.row.api_only);
    EXPECT_THROW((void)ops::peers::resolveRef(ref), ops::Denied);
    EXPECT_THROW((void)ops::peers::introduce(super, ref, "https://price.example"), ops::Invalid);
    EXPECT_TRUE(ops::peers::introduce(super, ref, "price.example:36972").introduction_address);
    EXPECT_FALSE(ops::peers::introduce(super, ref, "").introduction_address);
    {
        Client client(port, a);
        ASSERT_TRUE(client.connect());
        ASSERT_TRUE(isOk(client.call("peer.hello", helloFrom(linked.nodeA))));
        EXPECT_TRUE(isOk(client.call("peer.ping")));
        EXPECT_FALSE(isOk(client.call("peer.mirror.offer")));
        EXPECT_FALSE(isOk(client.call("peer.opaque.offer")));
        EXPECT_FALSE(isOk(client.call("peer.introduction.set")));
    }
    const auto upgraded = link(a, a.deviceId(), nullptr, "upgrade", linked.nodeA);
    EXPECT_EQ(upgraded.row.id, linked.row.id);
    EXPECT_EQ(upgraded.row.spki_sha256, linked.row.spki_sha256);
    EXPECT_FALSE(ops::peers::resolveRef(ref).api_only);
    Client again(port, a);
    EXPECT_FALSE(again.connect("/ws/peer-upgrade"));
    (void)ops::peers::unlink(super, ref);
}

TEST_F(PeerLinkDbTest, PriceKeyFollowsItsApiSessionAndDoesNotAuthorizeOtherPeersByDefault) {
    struct Restore {
        config::Config saved = config::Registry::get();
        ~Restore() { config::Registry::set(saved); }
    } restore;
    auto cfg = restore.saved;
    cfg.discovery = {};
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    config::Registry::set(cfg);
    const ClientIdentity a, b;
    const auto first = link(a, std::nullopt, nullptr, "api");
    const auto second = link(b);
    Client source(port, a), recipient(port, b);
    ASSERT_TRUE(source.connect());
    ASSERT_TRUE(recipient.connect());
    const auto hello = [](const Linked& peer) {
        auto data = helloFrom(peer.nodeA);
        data["features"] = json::array({"service_discovery", "price_artifact", "price_publishers"});
        return data;
    };
    ASSERT_TRUE(isOk(source.call("peer.hello", hello(first))));
    const auto links = vh::peer::linkService();
    links->wake();
    links->tickForTesting();
    const auto pem = test_support::recovery_pricing::fixturePublicKeyPem();
    const auto id = test_support::recovery_pricing::fixturePublisherId();
    const json offer{{"service", "prices"}, {"publisher_id", id}, {"hops", 1}, {"max_hops", 3},
                     {"valid_for_seconds", 100}};
    ASSERT_TRUE(source.answerNext("peer.ping", {{"time", 1}, {"services", json::array({offer})},
                                               {"price_publisher", pem.substr(pem.find('\n') + 1, 60)}}));
    ASSERT_TRUE(isOk(source.call("peer.ping")));
    ASSERT_EQ(links->pricePublisher(id), pem);
    ASSERT_TRUE(isOk(recipient.call("peer.hello", hello(second))));
    const auto hints = recipient.call("peer.ping").value().at("data");
    EXPECT_FALSE(hints.contains("price_publisher"));
    ASSERT_EQ(hints.at("services").size(), 1u);
    cfg.discovery.price_autodiscovery = true;
    config::Registry::set(cfg);
    const auto forwarded = recipient.call("peer.ping").value().at("data");
    EXPECT_FALSE(forwarded.contains("price_publisher"));
    EXPECT_FALSE(forwarded.contains("price_pairs"));
    cfg.discovery.price_max_hops = 0;
    config::Registry::set(cfg);
    EXPECT_TRUE(links->pricePublisher(id).empty());
    EXPECT_FALSE(recipient.call("peer.ping").value().at("data").contains("price_publisher"));
    cfg.discovery.price_max_hops = 3;
    config::Registry::set(cfg);
    (void)ops::peers::unlink(super, std::to_string(first.row.id));
    ASSERT_TRUE(source.closedByServer());
    EXPECT_TRUE(links->pricePublisher(id).empty());
    (void)ops::peers::unlink(super, std::to_string(second.row.id));
}

TEST_F(PeerLinkDbTest, AutomaticPricePairRequiresReceiverGrantLiveRadiusAndTheActualTlsKey) {
    struct Restore {
        config::Config saved = config::Registry::get();
        ~Restore() { config::Registry::set(saved); }
    } restore;
    auto cfg = restore.saved;
    cfg.discovery = {};
    cfg.discovery.price_autodiscovery = true;
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    config::Registry::set(cfg);
    const ClientIdentity a, b, stranger;
    const auto via = link(a);
    const auto ref = std::to_string(via.row.id);
    const auto links = vh::peer::linkService();
    Client intermediary(port, a), candidate(port, b);
    ASSERT_TRUE(intermediary.connect());
    ASSERT_TRUE(candidate.connect());
    auto hello = helloFrom(via.nodeA);
    hello["features"] = json::array({"service_discovery", "price_artifact", "price_publishers"});
    ASSERT_TRUE(isOk(intermediary.call("peer.hello", hello)));
    links->wake();
    links->tickForTesting();
    const json intro{{"spki", b.deviceId()}, {"address", ""}, {"publisher_id", ""},
                     {"hops", 3}, {"max_hops", 3}, {"valid_for_seconds", 90}};
    ASSERT_TRUE(intermediary.answerNext("peer.ping", {{"time", 1}, {"price_pairs", json::array({intro})}}));
    ASSERT_TRUE(isOk(intermediary.call("peer.ping")));
    const auto nonce = dc::randomNonce();
    const json proposal{{"card", vh::peer::toJson(cardOf("price-" + tag()))}, {"trust", "api"}, {"automatic", true},
                        {"commitment", dc::toHex(pc::commitment(b.publicKey().spkiSha256, nonce))}};
    EXPECT_FALSE(isOk(candidate.call("peer.pair.request", proposal)));
    (void)ops::peers::introduce(super, ref, "self.example:36972", 2, 2);
    EXPECT_FALSE(links->allowsPricePair(b.deviceId()));
    (void)ops::peers::introduce(super, ref, "self.example:36972", 2, 3);
    ASSERT_TRUE(links->allowsPricePair(b.deviceId()));
    EXPECT_FALSE(links->allowsPricePair(stranger.deviceId()));
    cfg.discovery.price_pair_max_hops = 2;
    config::Registry::set(cfg);
    EXPECT_FALSE(links->allowsPricePair(b.deviceId()));
    cfg.discovery.price_pair_max_hops = 3;
    config::Registry::set(cfg);
    auto full = proposal;
    full["trust"] = "full";
    EXPECT_FALSE(isOk(candidate.call("peer.pair.request", full)));
    const auto request = candidate.call("peer.pair.request", proposal);
    ASSERT_TRUE(isOk(request));
    const auto id = request->at("data").at("request_id").get<std::string>();
    EXPECT_TRUE(request->at("data").at("automatic").get<bool>());
    EXPECT_FALSE(db::query::peer::Peers::liveBySpki(b.deviceId()));
    ASSERT_TRUE(isOk(candidate.call("peer.pair.confirm", {{"request_id", id}, {"nonce_a", dc::toHex(nonce)}})));
    EXPECT_EQ(candidate.call("peer.pair.status", {{"request_id", id}})->at("data").value("state", ""), "approved");
    const auto row = db::query::peer::Peers::liveBySpki(b.deviceId());
    ASSERT_TRUE(row);
    EXPECT_TRUE(row->api_only);
    EXPECT_EQ(row->compared_by, "price_policy");
    EXPECT_FALSE(row->approved_by);
    EXPECT_THROW((void)ops::peers::introduce(super, std::to_string(row->id), "x:1234", 7, 3), ops::Invalid);
    (void)ops::peers::unlink(super, std::to_string(row->id));
    EXPECT_FALSE(isOk(candidate.call("peer.pair.request", proposal))) << "unlink cannot automatically reverse itself";
    (void)ops::peers::unlink(super, ref);
}

TEST_F(PeerLinkDbTest, DiscoveryRelaysOnlyAcrossDifferentLiveNegotiatedLinks) {
    struct Restore {
        config::Config saved = config::Registry::get();
        ~Restore() { config::Registry::set(saved); }
    } restore;
    auto cfg = restore.saved;
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    cfg.discovery = {};
    config::Registry::set(cfg);
    const ClientIdentity a, b;
    const auto first = link(a);
    const auto second = link(b);
    Client source(port, a), recipient(port, b);
    ASSERT_TRUE(source.connect());
    ASSERT_TRUE(recipient.connect());
    const auto hello = [](const Linked& peer) {
        auto data = helloFrom(peer.nodeA);
        data["features"] = json::array({"service_discovery"});
        return data;
    };
    ASSERT_TRUE(isOk(source.call("peer.hello", hello(first))));
    const auto links = vh::peer::linkService();
    links->wake();
    links->tickForTesting();
    const std::string publisher(64, 'b');
    const json offer{{"service", "prices"}, {"publisher_id", publisher}, {"hops", 1}, {"max_hops", 3},
                     {"valid_for_seconds", 100}};
    ASSERT_TRUE(source.answerNext("peer.ping", {{"time", 1}, {"services", json::array({offer})}}));
    const auto back = source.call("peer.ping");
    ASSERT_TRUE(isOk(back));
    EXPECT_TRUE(back->at("data").at("services").empty()) << "never echo back to the source";
    ASSERT_TRUE(isOk(recipient.call("peer.hello", hello(second))));
    const auto reply = recipient.call("peer.ping");
    ASSERT_TRUE(isOk(reply));
    const auto& items = reply->at("data").at("services");
    ASSERT_EQ(items.size(), 1u);
    EXPECT_EQ(items.front().at("publisher_id"), publisher);
    EXPECT_EQ(items.front().at("hops"), 2);
    EXPECT_EQ(items.front().size(), 5u);
    cfg.discovery.accept_max_hops = 0;
    config::Registry::set(cfg);
    EXPECT_TRUE(recipient.call("peer.ping").value().at("data").at("services").empty());
    cfg.discovery.accept_max_hops = 3;
    config::Registry::set(cfg);
    (void)ops::peers::unlink(super, std::to_string(first.row.id));
    ASSERT_TRUE(source.closedByServer());
    EXPECT_TRUE(recipient.call("peer.ping").value().at("data").at("services").empty());
    (void)ops::peers::unlink(super, std::to_string(second.row.id));
}

TEST_F(PeerLinkDbTest, SuggestOnlyWhileScrapingAndAcceptingTheMutualNeighborsRoute) {
    namespace pricing = storage::s3::pricing;
    struct Restore {
        config::Config saved = config::Registry::get();
        pricing::ManagedPriceBotStatus bot = pricing::managedPriceBotStatus();
        pricing::PriceCatalogTrust trust = pricing::nodePublisherTrust();
        ~Restore() {
            pricing::publishManagedPriceBotStatus(bot);
            pricing::setNodePublisherTrust(trust);
            config::Registry::set(saved);
        }
    } restore;
    auto cfg = restore.saved;
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    cfg.discovery = {};
    config::Registry::set(cfg);
    const auto key = pricing::NodePublisherKey::fromSeed(pricing::NodePublisherKey::generateSeed().bytes());
    pricing::setNodePublisherTrust(key->trust());
    const ClientIdentity z;
    const auto via = link(z, std::nullopt, nullptr, "api");
    Client relay(port, z);
    ASSERT_TRUE(relay.connect());
    auto hello = helloFrom(via.nodeA);
    hello["features"] = json::array({"service_discovery", "price_artifact", "price_standby", "price_introductions"});
    ASSERT_TRUE(isOk(relay.call("peer.hello", hello)));
    const auto links = vh::peer::linkService();
    links->wake();
    links->tickForTesting();
    const std::string publisher(64, 'c');
    const json offer{{"service", "prices"}, {"publisher_id", publisher}, {"hops", 2}, {"max_hops", 3},
                     {"valid_for_seconds", 100}};
    const json intro{{"publisher_id", publisher}, {"address", "other.example.org:36972"}, {"valid_for_seconds", 60}};
    ASSERT_TRUE(relay.answerNext("peer.ping", {{"time", 10}, {"services", json::array({offer})},
                                               {"price_introductions", json::array({intro})}}));
    const auto back = relay.call("peer.ping").value().at("data");
    EXPECT_FALSE(back.contains("introduction_address"));
    EXPECT_FALSE(back.contains("price_introductions"));
    pricing::ManagedPriceBotStatus bot;
    bot.state = "running";
    bot.health_status = "ok";
    pricing::publishManagedPriceBotStatus(bot);
    const auto ref = std::to_string(via.row.id);
    const auto suggestions = [&] { return ops::peers::get(super, ref).health.introductions; };
    EXPECT_EQ(suggestions(), std::vector<std::string>{"other.example.org:36972"});
    EXPECT_EQ(ops::peers::list(super).size(), 1u);
    cfg.discovery.accept_max_hops = 1;
    config::Registry::set(cfg);
    EXPECT_TRUE(suggestions().empty());
    cfg.discovery.accept_max_hops = 3;
    config::Registry::set(cfg);
    bot.state = "standby";
    pricing::publishManagedPriceBotStatus(bot);
    EXPECT_TRUE(suggestions().empty());
    (void)ops::peers::unlink(super, ref);
}

TEST_F(PeerLinkDbTest, OnlyIntroduceAnOptedInScraperToAnotherLiveScraper) {
    struct Restore {
        config::Config saved = config::Registry::get();
        ~Restore() { config::Registry::set(saved); }
    } restore;
    auto cfg = restore.saved;
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    cfg.discovery = {};
    config::Registry::set(cfg);
    const ClientIdentity a, b;
    const auto first = link(a, std::nullopt, nullptr, "api");
    const auto second = link(b);
    Client source(port, a), recipient(port, b);
    const auto links = vh::peer::linkService();
    const auto announce = [&](Client& client, const Linked& peer, char key, bool optIn) {
        ASSERT_TRUE(client.connect());
        auto hello = helloFrom(peer.nodeA);
        hello["features"] = json::array({"service_discovery", "price_artifact", "price_standby", "price_introductions"});
        ASSERT_TRUE(isOk(client.call("peer.hello", hello)));
        links->wake();
        links->tickForTesting();
        const std::string publisher(64, key);
        const json offer{{"service", "prices"}, {"publisher_id", publisher}, {"hops", 1}, {"max_hops", 3},
                         {"valid_for_seconds", 100}};
        json reply{{"time", 10}, {"services", json::array({offer})},
                   {"price_scraper", {{"publisher_id", publisher}, {"started_at", 1}}}};
        if (optIn) reply["introduction_address"] = "prices.example.org:36972";
        ASSERT_TRUE(client.answerNext("peer.ping", reply));
    };
    announce(source, first, 'a', true);
    announce(recipient, second, 'b', false);
    const auto ping = recipient.call("peer.ping").value().at("data");
    const auto& intro = ping.at("price_introductions").at(0);
    EXPECT_EQ(intro.at("address"), "prices.example.org:36972");
    EXPECT_EQ(intro.size(), 3u);
    EXPECT_FALSE(source.call("peer.ping").value().at("data").contains("price_introductions"));
    namespace prices = vh::peer::prices;
    const auto at = std::chrono::steady_clock::now();
    vh::peer::discovery::Routes offers{{std::string(64, 'a'), 2, 3, at + 20s}};
    const auto valid = prices::introductions(ping, offers, at);
    ASSERT_EQ(valid.size(), 1u);
    EXPECT_EQ(valid.front().until, at + 20s);
    for (const auto& address : {"https://other", "a:1 --trust full", "host", "-opt:12", "host:65536"}) {
        auto invalid = ping;
        invalid["price_introductions"][0]["address"] = address;
        EXPECT_TRUE(prices::introductions(invalid, offers, at).empty());
    }
    offers.front().hops = 3;
    EXPECT_TRUE(prices::introductions(ping, offers, at).empty());
    cfg.discovery.max_hops = 1;
    config::Registry::set(cfg);
    EXPECT_FALSE(recipient.call("peer.ping").value().at("data").contains("price_introductions"));
    (void)ops::peers::unlink(super, std::to_string(first.row.id));
    (void)ops::peers::unlink(super, std::to_string(second.row.id));
}

TEST_F(PeerLinkDbTest, PriceRelayChecksLiveRouteAndLimitsEvenForACacheHit) {
    namespace pricing = storage::s3::pricing;
    namespace prices = vh::peer::prices;
    const test_support::price_signing::TestSigner signer;
    const auto publisher = pricing::priceKeyId(signer.publicPem());
    struct Restore {
        config::Config saved = config::Registry::get();
        std::filesystem::path key = std::filesystem::temp_directory_path() / ("vh-prices-" + tag() + ".pem");
        ~Restore() {
            config::Registry::set(saved);
            std::filesystem::remove(key);
        }
    } restore;
    std::ofstream(restore.key) << signer.publicPem();
    auto cfg = restore.saved;
    cfg.pricing.enabled = true;
    cfg.pricing.source_policy = config::PricingSourcePolicy::Sovereign;
    cfg.pricing.storage_rates_api.signature_public_key_path = restore.key;
    cfg.discovery = {};
    config::Registry::set(cfg);

    // A current catalog independent of wall-clock time and of any production publisher.
    auto files = test_support::recovery_pricing::fixtureFiles();
    auto manifest = json::parse(files.at("manifest.json"));
    const auto expiry = pricing::formatPriceCatalogTime(std::chrono::system_clock::now() + 24h);
    for (auto& ref : manifest.at("profiles")) {
        auto& bytes = files.at(ref.at("href").get<std::string>());
        auto profile = json::parse(bytes);
        profile["expires_at"] = expiry;
        bytes = profile.dump();
        ref["expires_at"] = expiry;
        ref["sha256"] = storage::s3::curl::sha256Hex(bytes);
    }
    files.at("manifest.json") = manifest.dump();
    for (auto& [name, bytes] : files)
        if (!name.ends_with(".sig")) files.at(name + ".sig") = signer.sign(bytes);
    const auto store = pricing::sharedPriceCatalog();
    const auto bundle = store->verifyArtifact(publisher, pricing::packPriceCatalogBundle(files));
    ASSERT_TRUE(bundle);
    ASSERT_LT(bundle->bytes.size(), prices::kChunk);
    const auto part = prices::chunk(*bundle, 0);

    const ClientIdentity a, b;
    const auto first = link(a);
    const auto second = link(b);
    Client source(port, a), recipient(port, b);
    ASSERT_TRUE(source.connect());
    ASSERT_TRUE(recipient.connect());
    const auto hello = [](const Linked& peer) {
        auto data = helloFrom(peer.nodeA);
        data["features"] = json::array({"service_discovery", "price_artifact", "price_standby"});
        return data;
    };
    ASSERT_TRUE(isOk(source.call("peer.hello", hello(first))));
    const auto links = vh::peer::linkService();
    links->wake();
    links->tickForTesting();
    const json offer{{"service", "prices"}, {"publisher_id", publisher}, {"hops", 1}, {"max_hops", 3},
                     {"valid_for_seconds", 100}};
    ASSERT_TRUE(source.answerNext("peer.ping", {{"time", 10}, {"services", json::array({offer})},
                                              {"price_scraper", {{"publisher_id", publisher}, {"started_at", 1}}}}));
    const std::string local(64, 'e');
    const json request{{"hops", 1}, {"max_hops", 3}, {"publisher_id", publisher}, {"offset", 0}};
    EXPECT_EQ(replyCode(source.call(prices::kCommand, request)), "not_found") << "never bounce to the sender";
    ASSERT_TRUE(isOk(recipient.call("peer.hello", hello(second))));
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, json::object())), "invalid");
    auto shortRequest = request;
    shortRequest["max_hops"] = 1;
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, shortRequest)), "not_found");

    auto result = std::async(std::launch::async, [&] { return recipient.call(prices::kCommand, request); });
    json forwarded;
    ASSERT_TRUE(source.answerNext(prices::kCommand, part, &forwarded));
    EXPECT_EQ(forwarded.at("hops"), 2);
    EXPECT_EQ(forwarded.at("max_hops"), 2);
    EXPECT_EQ(forwarded.at("publisher_id"), publisher);
    auto reply = result.get();
    ASSERT_TRUE(isOk(reply));
    EXPECT_EQ(reply->at("data"), part);
    // No second answer from source, and no adoption as a local catalog.
    reply = recipient.call(prices::kCommand, request);
    ASSERT_TRUE(isOk(reply));
    EXPECT_EQ(reply->at("data"), part);
    EXPECT_FALSE(store->cachedBundlePath(publisher));

    // A local consumer tries a direct offer first. The corrupt answer must not prevent a second path.
    links->wake();
    links->tickForTesting();
    auto distant = offer;
    distant["hops"] = 2;
    ASSERT_TRUE(recipient.answerNext("peer.ping", {{"time", 1}, {"services", json::array({distant})}}));
    ASSERT_TRUE(isOk(recipient.call("peer.ping")));
    const std::vector<pricing::PriceProfileTarget> targets{
        {.provider = "backblaze-b2", .region = "global", .storage_class = "standard"}};
    auto consumer = std::async(std::launch::async, [&] {
        return links->acquirePrices({*store, targets, [] { return false; }});
    });
    ASSERT_TRUE(source.answerNext(prices::kCommand, json::object(), &forwarded));
    EXPECT_EQ(forwarded.at("max_hops"), 1);
    ASSERT_TRUE(recipient.answerNext(prices::kCommand, part, &forwarded));
    EXPECT_EQ(forwarded.at("max_hops"), 2);
    EXPECT_EQ(consumer.get(), true);
    EXPECT_TRUE(links->preferredScrapers(local).empty()) << "relay success cannot establish a direct scraper";
    auto direct = std::async(std::launch::async, [&] {
        return links->acquirePrices({*store, targets, [] { return false; }});
    });
    ASSERT_TRUE(source.answerNext(prices::kCommand, part));
    EXPECT_EQ(direct.get(), true);
    EXPECT_EQ(links->preferredScrapers(local), std::vector<std::string>{publisher});
    EXPECT_EQ(store->getProfile(targets.front()).source, "peer");
    EXPECT_FALSE(store->cachedBundlePath(publisher));
    EXPECT_TRUE(store->availableBundles().empty());
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, shortRequest)), "not_found");
    cfg.discovery.accept_max_hops = 0;
    config::Registry::set(cfg);
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, request)), "not_found");
    cfg.discovery.accept_max_hops = 3;
    config::Registry::set(cfg);
    (void)ops::peers::unlink(super, std::to_string(first.row.id));
    ASSERT_TRUE(source.closedByServer());
    EXPECT_TRUE(links->preferredScrapers(local).empty());
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, request)), "not_found");

    // A locally held generation is still available to a direct neighbor with incoming offers disabled.
    pricing::writePriceCatalogCache(paths::getBackingPath() / "price-cache" / "catalogs", publisher, files, bundle->bytes);
    cfg.discovery.accept_max_hops = 0;
    cfg.discovery.max_hops = 1;
    config::Registry::set(cfg);
    reply = recipient.call(prices::kCommand, shortRequest);
    ASSERT_TRUE(isOk(reply));
    EXPECT_EQ(reply->at("data"), part);
    cfg.discovery.max_hops = 0;
    config::Registry::set(cfg);
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, request)), "not_found");
    cfg.discovery.max_hops = 3;
    cfg.pricing.enabled = false;
    config::Registry::set(cfg);
    EXPECT_EQ(replyCode(recipient.call(prices::kCommand, request)), "not_found");
    (void)ops::peers::unlink(super, std::to_string(second.row.id));
}

TEST_F(PeerLinkDbTest, TwoServersPairByNumberMatchingAndTheLinkedKeyGetsAPeerSession) {
    const ClientIdentity a;
    const auto linked = link(a);
    EXPECT_EQ(linked.row.spki_sha256, a.deviceId());
    EXPECT_EQ(linked.row.compared_by, "person");
    const auto audited = linkAudit(linked.row.id);
    EXPECT_EQ(audited.value("compared_by", ""), "person");
    EXPECT_EQ(audited.value("pinned", true), false) << audited.dump();
    EXPECT_EQ(linked.row.sharing, "identities");
    EXPECT_EQ(linked.row.approved_by, super->id);
    EXPECT_FALSE(vh::device::Pairing::instance().window(vh::device::PairingClock::now())) << "the window closed";

    Client client(port, a);
    ASSERT_TRUE(client.connect());
    const auto hello = client.call("peer.hello", helloFrom(linked.nodeA));
    ASSERT_TRUE(isOk(hello)) << (hello ? hello->dump() : "no reply");
    EXPECT_EQ(hello->at("data").at("node_id"), db::query::device::Devices::nodeId());
    const auto session = serverSession(a, true);
    ASSERT_TRUE(session);
    EXPECT_TRUE(session->isPeerSession());
    EXPECT_EQ(session->user, nullptr);
    EXPECT_TRUE(session->peerPrincipal()->inbound);
    // Invariant 1, end to end: the wire set answers, anything else is refused whatever it is.
    const auto pong = client.call("peer.ping");
    ASSERT_TRUE(isOk(pong));
    EXPECT_FALSE(pong->at("data").contains("services")) << "no feature negotiated";
    EXPECT_TRUE(isOk(client.call("meta.contract.get")));
    for (const auto* refused : {"device.list", "storage.vault.list", "fs.dir.list", "peer.list", "auth.users.list",
                                "vault.keys.export", "peer.pairing.open", "settings.get"}) {
        const auto r = client.call(refused, json::object());
        ASSERT_TRUE(r) << refused;
        EXPECT_EQ(r->value("status", ""), "UNAUTHORIZED") << refused;
    }
    const auto health = vh::peer::linkService()->health(linked.row.id);
    EXPECT_TRUE(health.connected);
    EXPECT_EQ(health.dialed_by, "peer");
    EXPECT_EQ(health.peer_version, "1.27.0");
    EXPECT_EQ(health.protocol_compatible, true);
    // The key exchange the link's TLS handshake negotiated (the client offers OpenSSL's defaults).
    EXPECT_EQ(health.tls_group, std::optional<std::string>(protocols::device::tls::hybridAvailable() ? "X25519MLKEM768"
                                                                                                      : "x25519"));
    EXPECT_EQ(vh::peer::toJson(health).at("tls_group"), *health.tls_group);
    // A hello naming another node is refused.
    EXPECT_EQ(replyCode(client.call("peer.hello", helloFrom("someone-else"))), "invalid");
    // The sweeper leaves a link alone: the link service owns its liveness.
    EXPECT_EQ(protocols::ws::ConnectionLifecycleManager::verdict(*session, std::chrono::system_clock::now() + 1h, 60s),
              protocols::ws::ConnectionLifecycleManager::SweepVerdict::Keep);
    // peer.endpoints: stored as advertised, answered with this server's.
    json advertised = json::object();
    advertised["host"] = "10.9.9.9";
    advertised["port"] = 4443;
    const auto ep = client.call("peer.endpoints", {{"endpoints", json::array({advertised})}});
    ASSERT_TRUE(isOk(ep));
    EXPECT_TRUE(ep->at("data").at("endpoints").is_array());
    const auto row = db::query::peer::Peers::byId(linked.row.id);
    ASSERT_EQ(row->endpoints.size(), 1u);
    EXPECT_EQ(row->endpoints.front().host, "10.9.9.9");
    (void)ops::peers::unlink(super, std::to_string(linked.row.id));
}

TEST_F(PeerLinkDbTest, TheBrokeredPathRefusesAnyOtherRequestingKey) {
    const ClientIdentity a, other;
    // Desktop's pin for A is `other`: A's request is denied, and no row is written.
    (void)handler::Peers::pairingOpen(console(super));
    Client client(port, a);
    ASSERT_TRUE(client.connect());
    const auto nonceA = dc::randomNonce();
    const auto request = client.call("peer.pair.request",
                                     {{"card", vh::peer::toJson(cardOf("node-b-" + tag()))},
                                      {"commitment", dc::toHex(pc::commitment(a.publicKey().spkiSha256, nonceA))}});
    ASSERT_TRUE(isOk(request));
    const auto requestId = request->at("data").at("request_id").get<std::string>();
    ASSERT_TRUE(isOk(client.call("peer.pair.confirm", {{"request_id", requestId}, {"nonce_a", dc::toHex(nonceA)}})));
    const auto code = *vh::peer::Pairing::instance().codeForTesting(requestId);
    EXPECT_THROW((void)handler::Peers::pairingApprove(
                     {{"request_id", requestId}, {"code", code}, {"expect_spki", other.deviceId()}}, console(super)),
                 ops::Invalid);
    EXPECT_EQ(client.call("peer.pair.status", {{"request_id", requestId}})->at("data").value("state", ""), "denied");
    EXPECT_FALSE(db::query::peer::Peers::liveBySpki(a.deviceId()));
    // With the right pin, approved over Desktop's device session, it links, compared by Desktop.
    const ClientIdentity b;
    const auto desktop = desktopSession();
    const auto linked = link(b, b.deviceId(), desktop);
    EXPECT_EQ(linked.row.compared_by, "desktop");
    auto audited = linkAudit(linked.row.id);
    EXPECT_EQ(audited.value("compared_by", ""), "desktop");
    EXPECT_EQ(audited.value("pinned", false), true) << audited.dump();
    (void)ops::peers::unlink(super, std::to_string(linked.row.id));
    desktop->close();
    // A person who pins the key (the host socket, or the console) is recorded as a person; the pin is in the audit.
    const ClientIdentity c;
    {
        const auth::stepup::Scope host(auth::stepup::Channel::Host);
        const auto pinned = link(c, c.deviceId());
        EXPECT_EQ(pinned.row.compared_by, "person") << "who compared, not whether a key was pinned";
        audited = linkAudit(pinned.row.id);
        EXPECT_EQ(audited.value("compared_by", ""), "person");
        EXPECT_EQ(audited.value("pinned", false), true) << audited.dump();
        (void)ops::peers::unlink(super, std::to_string(pinned.row.id));
    }
}

// Invariant 2: a key in `peer` is never accepted as a device, and a key in `devices` never as a peer.
TEST_F(PeerLinkDbTest, AKeyIsADevicesOrAServersNeverBoth) {
    const ClientIdentity serverKey;
    const auto linked = link(serverKey);
    // The linked server's key asking to pair as a device: refused.
    (void)handler::Devices::pairingOpen(console(super));
    {
        Client client(port, serverKey);
        ASSERT_TRUE(client.connect());
        const auto r = client.call("device.pair.request", {{"name", "Mac"}, {"platform", "macOS"},
                                                           {"commitment", dc::toHex(dc::randomNonce())}});
        ASSERT_TRUE(r);
        EXPECT_EQ(r->value("status", ""), "UNAUTHORIZED") << "a linked key's connection is a Peer session: device.* is refused";
    }
    (void)handler::Devices::pairingClose(json::object(), console(super));
    const auto asPeer = vh::device::authorize(serverKey.publicKey(), "127.0.0.1");
    EXPECT_TRUE(asPeer.linked);
    EXPECT_FALSE(asPeer.user) << "a linked server never acts as a user";

    // A device's key (live or revoked) asking to link: refused, and never authorized as a peer.
    const ClientIdentity deviceKey;
    const auto device = db::query::device::Devices::insert({.user_id = super->id, .approved_by = super->id,
                                                            .name = "Mac", .platform = "macOS", .app_version = "1",
                                                            .spki_sha256 = deviceKey.deviceId(), .last_ip = "127.0.0.1"});
    (void)handler::Peers::pairingOpen(console(super));
    {
        // Its connection is a Device session, which never runs the dialling server's side of pairing.
        Client client(port, deviceKey);
        ASSERT_TRUE(client.connect());
        const auto r = client.call("peer.pair.request", {{"card", vh::peer::toJson(cardOf("node-d-" + tag()))},
                                                         {"commitment", dc::toHex(dc::randomNonce())}});
        EXPECT_EQ(r->value("status", ""), "UNAUTHORIZED");
    }
    (void)db::query::device::Devices::revoke(device.id);
    {
        // Revoked: a pairing-only connection now, and the key is still a device's.
        Client client(port, deviceKey);
        ASSERT_TRUE(client.connect());
        const auto r = client.call("peer.pair.request", {{"card", vh::peer::toJson(cardOf("node-d-" + tag()))},
                                                         {"commitment", dc::toHex(dc::randomNonce())}});
        EXPECT_EQ(replyCode(r), "conflict");
    }
    // Even a row written behind the service's back for a device key is never a peer: devices are looked up first.
    (void)db::query::peer::Peers::insert({.node_id = "node-x-" + tag(), .name = "x", .spki_sha256 = deviceKey.deviceId()});
    const auto deviceAuth = vh::device::authorize(deviceKey.publicKey(), "127.0.0.1");
    EXPECT_FALSE(deviceAuth.linked);
    (void)vh::device::Pairing::instance().close(super->id, true, vh::device::PairingClock::now(),
                                                vh::device::WindowKind::Peer);
    (void)ops::peers::unlink(super, std::to_string(linked.row.id));
}

// Invariant 7: a revoked peer is refused at the handshake, and its open connections are closed in the unlinking's wake.
TEST_F(PeerLinkDbTest, UnlinkingClosesTheLinkAndTheKeyIsRefusedFromThen) {
    const ClientIdentity a;
    const auto linked = link(a);
    Client client(port, a);
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(isOk(client.call("peer.hello", helloFrom(linked.nodeA))));
    const auto unlinked = ops::peers::unlink(super, std::to_string(linked.row.id));
    EXPECT_TRUE(unlinked.revoked());
    EXPECT_TRUE(client.closedByServer()) << "closed at once (after the peer.unlinked notice)";
    Client again(port, a);
    ASSERT_TRUE(again.connect());
    EXPECT_EQ(replyCode(again.call("peer.ping")), "device_unknown") << "the revoked key is a stranger's now";
    EXPECT_FALSE(vh::device::authorize(a.publicKey(), "127.0.0.1").linked);
    EXPECT_THROW((void)ops::peers::unlink(super, std::to_string(linked.row.id)), ops::Conflict);
    // Linking the same server again writes a new row; the revoked one stays for the audit trail.
    const auto relinked = link(a);
    EXPECT_NE(relinked.row.id, linked.row.id);
    EXPECT_TRUE(db::query::peer::Peers::byId(linked.row.id)->revoked());
    // The peer unlinking this server (peer.unlinked) revokes the row here too.
    Client live(port, a);
    ASSERT_TRUE(live.connect());
    ASSERT_TRUE(isOk(live.call("peer.hello", helloFrom(relinked.nodeA))));
    EXPECT_TRUE(isOk(live.call("peer.unlinked")));
    EXPECT_TRUE(db::query::peer::Peers::byId(relinked.row.id)->revoked());
    EXPECT_TRUE(live.closedByServer());
}

// Invariant 5: the dialling side never completes a handshake with a key other than its pin (or expect_spki).
TEST_F(PeerLinkDbTest, TheDiallingEndCompletesOnlyWithItsPin) {
    const auto tls = protocols::device::makeClientContext(*vh::device::ServerIdentity::generate());
    const auto dialWith = [&](const std::string& pin) {
        std::promise<protocols::ws::client::DialResult> done;
        auto future = done.get_future();
        protocols::ws::client::dial(*ioc,
                                    {.host = "127.0.0.1", .port = port, .target = "/ws", .tls = tls,
                                     .acceptCertificate = [pin](X509* leaf) {
                                         const auto key = dc::p256KeyOf(leaf);
                                         return key && dc::toHex(key->spkiSha256) == pin;
                                     },
                                     .timeout = 5s, .userAgent = "test"},
                                    [&done](protocols::ws::client::DialResult r) { done.set_value(std::move(r)); });
        return future.get();
    };
    const auto good = dialWith(server->spkiHex());
    EXPECT_TRUE(good.transport) << good.error;
    if (good.transport) {
        boost::system::error_code ignored;
        boost::beast::get_lowest_layer(good.transport->ws).close(ignored);
    }
    const auto bad = dialWith(std::string(64, 'a'));
    EXPECT_FALSE(bad.transport);
    EXPECT_NE(bad.error.find("TLS"), std::string::npos) << bad.error;

    // The link service with a row whose pin is not this listener's key: it dials and never connects.
    const auto links = vh::peer::linkService();
    auto row = db::query::peer::Peers::insert({.node_id = "node-pin-" + tag(), .name = "pinned",
                                               .spki_sha256 = std::string(64, 'b'),
                                               .endpoints = {{.host = "127.0.0.1", .port = port, .kind = "loopback"}}});
    const auto before = links->dialsStarted();
    links->wake();
    links->tickForTesting();
    EXPECT_GE(links->dialsStarted(), before + 1);
    vh::peer::Health h;
    for (int i = 0; i < 100 && !h.last_error; ++i) {
        std::this_thread::sleep_for(50ms);
        h = links->health(row.id);
    }
    EXPECT_FALSE(h.connected);
    ASSERT_TRUE(h.last_error);
    EXPECT_NE(h.last_error->find("TLS handshake failed"), std::string::npos) << *h.last_error;
    (void)db::query::peer::Peers::revoke(row.id);

    // Pairing's dialling side: expect_spki other than the listener's key never gets as far as a request.
    (void)handler::Peers::pairingOpen(console(super));
    const auto attempt = ops::peers::linkStart(super, {{.host = "127.0.0.1", .port = port, .kind = "manual"}},
                                               std::string(64, 'c'));
    vh::peer::LinkAttempt a = attempt;
    for (int i = 0; i < 200 && !a.finished(); ++i) {
        std::this_thread::sleep_for(50ms);
        a = ops::peers::linkStatus(super, attempt.id);
    }
    EXPECT_EQ(a.state, "failed");
    EXPECT_NE(a.error.find("not the expected"), std::string::npos) << a.error;
    EXPECT_EQ(a.compared_by, "person") << "a pinned start by a person stays a person's";
    // Started over Desktop's device session, the attempt (and the row it would write) is Desktop's.
    {
        const auto desktop = desktopSession();
        const auth::stepup::Scope scope(desktop);
        const auto viaDesktop = ops::peers::linkStart(super, {{.host = "127.0.0.1", .port = port, .kind = "manual"}},
                                                      std::string(64, 'd'));
        EXPECT_EQ(viaDesktop.compared_by, "desktop");
        vh::peer::LinkAttempt d = viaDesktop;
        for (int i = 0; i < 200 && !d.finished(); ++i) {
            std::this_thread::sleep_for(50ms);
            d = ops::peers::linkStatus(super, viaDesktop.id);
        }
        EXPECT_EQ(d.state, "failed");
        desktop->close();
    }
    EXPECT_TRUE(vh::peer::Pairing::instance().pending(super->id, vh::device::PairingClock::now()).empty());
    // Trust on first use never accepts this server's own key (an address that loops back here).
    const auto self = ops::peers::linkStart(super, {{.host = "127.0.0.1", .port = port, .kind = "manual"}}, std::nullopt);
    a = self;
    for (int i = 0; i < 200 && !a.finished(); ++i) {
        std::this_thread::sleep_for(50ms);
        a = ops::peers::linkStatus(super, self.id);
    }
    EXPECT_EQ(a.state, "failed");
    EXPECT_NE(a.error.find("this server"), std::string::npos) << a.error;
    (void)handler::Peers::pairingClose(console(super));
}

TEST_F(PeerLinkDbTest, ARotationAnnouncementIsVerifiedAndTheAnnouncedKeyTakesOver) {
    const ClientIdentity a, next, stranger;
    const auto linked = link(a);
    Client client(port, a);
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(isOk(client.call("peer.hello", helloFrom(linked.nodeA))));
    const auto announce = [&](const ClientIdentity& signer, const uint64_t counter) {
        const auto msg = pc::rotationMessage(next.publicKey().spkiSha256, server->spkiSha256(), linked.nodeA, counter);
        return client.call("peer.identity.rotate", {{"next_spki_sha256", next.deviceId()}, {"counter", counter},
                                                    {"signature", dc::toBase64(signer.sign(msg))}});
    };
    EXPECT_EQ(replyCode(announce(stranger, 2)), "invalid") << "signed by another key";
    ASSERT_TRUE(isOk(announce(a, 2)));
    EXPECT_EQ(db::query::peer::Peers::byId(linked.row.id)->next_spki_sha256, next.deviceId());
    EXPECT_EQ(replyCode(announce(a, 2)), "conflict") << "a replay";
    EXPECT_EQ(replyCode(announce(a, 1)), "conflict") << "an older one";

    // The new key in use: a Peer session, and it is the pin from then on.
    Client rotated(port, next);
    ASSERT_TRUE(rotated.connect());
    EXPECT_TRUE(isOk(rotated.call("peer.ping")));
    const auto row = db::query::peer::Peers::byId(linked.row.id);
    EXPECT_EQ(row->spki_sha256, next.deviceId());
    EXPECT_FALSE(row->next_spki_sha256);
    Client old(port, a);
    ASSERT_TRUE(old.connect());
    EXPECT_EQ(replyCode(old.call("peer.ping")), "device_unknown") << "the old key is dropped once the new one is seen";
    (void)ops::peers::unlink(super, std::to_string(linked.row.id));
}

// Who may make a link: the console steps up (device.trust, bound to the target), a full-access Desktop connected
// directly does not (RBAC alone, decision 2), nor does the host; a device reached through the relay never gets there.
// `sudo vh peer list` said only "this account cannot see linked servers". A refusal says who may and who is asking. Root
// (the host's system account, which sudo runs vh as) is not a super admin for linking or mirroring, as it is not for
// pairing devices: its refusal says to run vh without sudo, as one's own account.
TEST_F(PeerLinkDbTest, ARefusalSaysWhoMayAndWhoIsAsking) {
    const auto refusal = [](const std::function<void()>& call) {
        try {
            call();
        } catch (const ops::Denied& e) {
            return std::string(e.what());
        }
        return std::string("(not refused)");
    };
    // The host's root principal as the CLI server maps uid 0 to it (seeded by initdb, which the test database skips).
    rbac::identities::UserState rootState;
    rootState.name = "root";
    rootState.systemOnly = true;
    rootState.meta.linux_uid = 0;
    const auto root = rbac::identities::User::detached(0, std::move(rootState));
    auto text = refusal([&] { (void)ops::peers::list(root); });
    EXPECT_NE(text.find("linked servers are managed by super admins; you are signed in as root"), std::string::npos) << text;
    EXPECT_NE(text.find("without sudo"), std::string::npos) << text;
    text = refusal([&] { (void)ops::mirrors::list(root); });
    EXPECT_NE(text.find("you are signed in as root"), std::string::npos) << text;
    EXPECT_NE(text.find("without sudo"), std::string::npos) << text;

    const auto plain = test::identities::createUser("pl_plain_" + tag(), db::query::rbac::role::Admin::get("unprivileged"),
                                                    "pl_plain_" + tag() + "@vaulthalla.test");
    text = refusal([&] { (void)ops::peers::list(plain); });
    EXPECT_EQ(text, "linked servers are managed by super admins; you are signed in as " + plain->name() +
                        ", who cannot see linked servers");
    text = refusal([&] { (void)ops::mirrors::pending(plain); });
    EXPECT_NE(text.find("super admins of this server; you are signed in as " + plain->name()), std::string::npos) << text;
    EXPECT_NO_THROW((void)ops::peers::list(super));
}

TEST_F(PeerLinkDbTest, MakingALinkStepsUpInTheConsoleButNotOnADirectFullAccessDesktopOrTheHost) {
    namespace stepup = auth::stepup;
    auto web = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    web->user = super;
    web->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
    web->tokens->refreshToken->jti = "peer-link-jti-" + tag();
    web->tokens->refreshToken->aal = 1;
    web->tokens->refreshToken->amr = {"pwd"};
    web->tokens->refreshToken->authTime = std::chrono::system_clock::now() - 1h;
    const std::string target = "peer.link.start:tofu:127.0.0.1:1:full";
    {
        const stepup::Scope scope(web);
        try {
            (void)ops::peers::linkStart(super, {{.host = "127.0.0.1", .port = 1, .kind = "manual"}}, std::nullopt);
            ADD_FAILURE() << "the console linked without a step-up";
        } catch (const ops::StepUpRequired& e) {
            EXPECT_EQ(e.family, "device.trust");
            EXPECT_EQ(e.target, target);
        }
        web->stepUp().addGrant({.user_id = super->id, .refresh_jti = web->tokens->refreshToken->jti,
                                .family = stepup::Family::DeviceTrust, .target = target, .method = "test",
                                .expires_at = std::chrono::system_clock::now() + 5min});
        EXPECT_NO_THROW(stepup::requireForServerLink(target)) << "the grant for exactly this target";
    }
    const auto deviceWith = [&](const bool relayed) {
        auto p = std::make_shared<vh::device::Peer>();
        p->spki.fill(relayed ? 0x31 : 0x32);
        p->spkiHex = dc::toHex(p->spki);
        p->address = "10.0.0.7";
        p->deviceRowId = 9;
        p->relayed = relayed;
        return protocols::ws::Session::devicePrincipal(std::move(p), super, [] {});
    };
    const auto desktop = deviceWith(false);
    {
        const stepup::Scope scope(desktop);
        EXPECT_NO_THROW(stepup::requireForServerLink("peer.link.start:tofu:somewhere:1")) << "RBAC alone";
    }
    const auto relayed = deviceWith(true);
    {
        const stepup::Scope scope(relayed);
        EXPECT_THROW(stepup::requireForServerLink("peer.link.start:tofu:somewhere:1"), ops::StepUpRequired);
        try {
            (void)ops::peers::list(super);
            ADD_FAILURE() << "a relayed device listed linked servers";
        } catch (const ops::Refused& e) {
            EXPECT_EQ(e.code, "peer_forbidden");
        }
    }
    {
        const stepup::Scope host(stepup::Channel::Host);
        EXPECT_NO_THROW(stepup::requireForServerLink("peer.link.start:tofu:somewhere:1"));
    }
    desktop->close();
    relayed->close();
}

}
