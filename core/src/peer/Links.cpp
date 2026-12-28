#include "peer/Links.hpp"

#include "audit/Trail.hpp"
#include "concurrency/Backoff.hpp"
#include "config/Registry.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/peer/Peer.hpp"
#include "device/Crypto.hpp"
#include "device/ServerIdentity.hpp"
#include "fs/ops/file.hpp"
#include "json/Bounded.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "peer/Crypto.hpp"
#include "peer/Discovery.hpp"
#include "peer/Keys.hpp"
#include "peer/ObjectClient.hpp"
#include "peer/ProxyLane.hpp"
#include "peer/ProxyLinks.hpp"
#include "peer/PriceArtifact.hpp"
#include "protocols/SessionLifetimes.hpp"
#include "protocols/device/Endpoints.hpp"
#include "protocols/device/Listener.hpp"
#include "protocols/device/PeerObject.hpp"
#include "protocols/device/Tls.hpp"
#include "protocols/proxy/Front.hpp"
#include "protocols/proxy/Home.hpp"
#include "protocols/ws/Client.hpp"
#include "protocols/ws/ConnectionLimit.hpp"
#include "protocols/ws/Handler.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/TlsTransport.hpp"
#include "runtime/Manager.hpp"
#include "rbac/permission/device/Prices.hpp"
#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceCatalogService.hpp"
#include "storage/s3/pricing/PriceSourcePolicy.hpp"

#include <paths.h>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>

#include <fmt/format.h>
#include <openssl/x509.h>

#include <version.h>

#include <algorithm>
#include <filesystem>
#include <future>
#include <set>

namespace vh::peer {

namespace {

using json = nlohmann::json;
using SteadyClock = std::chrono::steady_clock;
namespace dc = vh::device::crypto;
using PricePermission = rbac::permission::device::PricePermissions;

uint32_t priceRadius(const Record& via, const config::ServicePolicy& policy, PricePermission permission) {
    const auto& limits = policy.discovery;
    if (!limits.price_autodiscovery || storage::s3::pricing::pricingPolicyBlocker(policy.pricing) ||
        via.revoked() || via.compared_by == "price_policy" ||
        !rbac::permission::device::Prices(static_cast<uint8_t>(via.price_pair_permissions)).has(permission)) return 0;
    return std::min({via.price_pair_radius, limits.price_pair_max_hops, limits.accept_max_hops, limits.max_hops});
}

constexpr auto kTick = std::chrono::seconds(1);
constexpr auto kRowReload = std::chrono::seconds(10);
constexpr auto kTouchEvery = std::chrono::minutes(5);
constexpr auto kAuditEvery = std::chrono::minutes(1);
constexpr auto kStatusPoll = std::chrono::seconds(2);
// How long a dialling attempt waits for the other server's approval: a window lives 10 minutes.
constexpr auto kAttemptLifetime = std::chrono::minutes(11);
constexpr unsigned kIoThreads = 2;

std::time_t wallNow() { return std::time(nullptr); }

std::string errorText(const json& answer) {
    if (const auto e = answer.find("error"); e != answer.end() && e->is_string()) return e->get<std::string>();
    return answer.value("status", std::string("ERROR"));
}

std::string errorCode(const json& answer) {
    if (const auto d = answer.find("data"); d != answer.end() && d->is_object())
        if (const auto c = d->find("code"); c != d->end() && c->is_string()) return c->get<std::string>();
    return {};
}

bool answeredOk(const std::optional<json>& answer) { return answer && answer->value("status", "") == "OK"; }

json dataOf(const json& answer) {
    if (const auto d = answer.find("data"); d != answer.end() && d->is_object()) return *d;
    return json::object();
}

}

// ---- answers this end waits for -----------------------------------------------------------------------------------

struct LinkService::Rpc {
    using Done = std::function<void(std::optional<json>)>;
    struct Pending {
        SteadyClock::time_point deadline;
        Done done;
    };

    std::mutex mutex;
    std::map<std::string, Pending> pending;
    uint64_t counter = 0;
    bool closed = false;

    // Sends {command, payload, requestId}; `done` runs once: with the answer, or nullopt (timed out, connection gone).
    std::string call(protocols::ws::Session& session, const std::string& command, json payload,
                     const std::chrono::milliseconds timeout, Done done) {
        std::string id;
        {
            std::scoped_lock lock(mutex);
            if (!closed) {
                id = "p" + std::to_string(++counter);
                pending.emplace(id, Pending{SteadyClock::now() + timeout, std::move(done)});
            }
        }
        if (id.empty()) {
            done(std::nullopt);
            return id;
        }
        session.send(json{{"command", command}, {"payload", std::move(payload)}, {"requestId", id}});
        return id;
    }

    bool onResponse(const json& frame) {
        const auto rid = frame.find("requestId");
        if (rid == frame.end() || !rid->is_string()) return false;
        Done done;
        {
            std::scoped_lock lock(mutex);
            const auto it = pending.find(rid->get<std::string>());
            if (it == pending.end()) return false;
            done = std::move(it->second.done);
            pending.erase(it);
        }
        done(std::optional<json>(std::in_place, frame));
        return true;
    }

    void forget(const std::string& id) {
        std::scoped_lock lock(mutex);
        pending.erase(id);
    }

    void sweep(const SteadyClock::time_point now) {
        std::vector<Done> expired;
        {
            std::scoped_lock lock(mutex);
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->second.deadline > now) {
                    ++it;
                    continue;
                }
                expired.push_back(std::move(it->second.done));
                it = pending.erase(it);
            }
        }
        for (auto& d : expired) d(std::nullopt);
    }

    void failAll() {
        std::map<std::string, Pending> all;
        {
            std::scoped_lock lock(mutex);
            closed = true;
            all.swap(pending);
        }
        for (auto& [_, p] : all) p.done(std::nullopt);
    }
};

namespace {

// Waits for one answer (threads that may block: a pairing attempt, a rotation's announcement).
std::optional<json> callAndWait(LinkService::Rpc& rpc, protocols::ws::Session& session, const std::string& command,
                                json payload, const std::chrono::milliseconds timeout,
                                const Transfers* transfers = nullptr, const std::function<bool()>& cancelled = {}) {
    auto promise = std::make_shared<std::promise<std::optional<json>>>();
    auto future = promise->get_future();
    const auto id = rpc.call(session, command, std::move(payload), timeout,
                             [promise](std::optional<json> answer) { promise->set_value(std::move(answer)); });
    const auto deadline = SteadyClock::now() + timeout + std::chrono::seconds(1);
    while (future.wait_until(transfers ? std::min(deadline, SteadyClock::now() + std::chrono::milliseconds(100))
                                       : deadline) != std::future_status::ready) {
        if (SteadyClock::now() < deadline && (!transfers || !transfers->stopping()) &&
            (!cancelled || !cancelled())) continue;
        rpc.forget(id);
        return std::nullopt;
    }
    return future.get();
}

}

// ---- one connection -------------------------------------------------------------------------------------------------

struct LinkService::Connection {
    std::shared_ptr<protocols::ws::Session> session;
    std::shared_ptr<Rpc> rpc;
    std::shared_ptr<const Principal> principal;
    std::string dialed_by;  // the node id that dialled it
    std::optional<std::string> tls_group;  // the key exchange its TLS handshake negotiated
    std::time_t opened_wall{wallNow()};
    SteadyClock::time_point opened{SteadyClock::now()};
    bool hello{false};
    bool closed{false};
    uint32_t peer_protocol{0};
    std::string peer_version{};
    std::vector<std::string> peer_features{};
    discovery::Routes services{};
    std::optional<prices::Publisher> publisher;
    prices::Referrals referrals;
    [[nodiscard]] bool exchangesPublishers() const {
        return carriesPrices() && std::ranges::find(peer_features, kFeaturePublishers) != peer_features.end();
    }
    [[nodiscard]] std::string publisherKey(const discovery::Route& route, const config::ServicePolicy& policy,
                                           const std::vector<Record>& rows, SteadyClock::time_point now) const {
        const auto& limits = policy.discovery;
        if (missed || !exchangesPublishers()) return {};
        if (!publisher || publisher->id != route.publisher || route.hops != 1 || route.until <= now ||
            !limits.price_max_hops || !limits.accept_max_hops) return {};
        if (!principal->api_only) {
            const auto row = std::ranges::find(rows, principal->peer_id, &Record::id);
            if (row == rows.end() || !priceRadius(*row, policy, PricePermission::Request)) return {};
        }
        return publisher->pem;
    }
    [[nodiscard]] bool discovers() const {
        return hello && !closed && peer_protocol == kPeerProtocol &&
               std::ranges::find(peer_features, kFeatureDiscovery) != peer_features.end();
    }
    [[nodiscard]] bool carriesPrices() const {
        return discovers() && std::ranges::find(peer_features, kFeaturePriceArtifact) != peer_features.end();
    }
    std::string introductionAddress;
    std::vector<prices::Introduction> suggestions;
    [[nodiscard]] bool introduces() const {
        return coordinatesPrices() && std::ranges::find(peer_features, kFeatureIntroductions) != peer_features.end();
    }
    std::optional<prices::Scraper> scraper;
    std::string verifiedDirectPublisher;  // successful consumer read on this very connection
    [[nodiscard]] bool coordinatesPrices() const {
        return carriesPrices() && std::ranges::find(peer_features, kFeaturePriceStandby) != peer_features.end();
    }
    std::optional<int64_t> rtt_ms{};
    int missed{0};
    bool ping_in_flight{false};
    SteadyClock::time_point last_ping{SteadyClock::now()};
    SteadyClock::time_point last_touch{};
};

json toJson(const Health& h) {
    const auto opt = [](const auto& v) { return v ? json(*v) : json(nullptr); };
    return {{"connected", h.connected},
            {"since", h.since ? json(static_cast<int64_t>(*h.since)) : json(nullptr)},
            {"dialed_by", opt(h.dialed_by)},
            {"address", opt(h.address)},
            {"rtt_ms", opt(h.rtt_ms)},
            {"peer_protocol", opt(h.peer_protocol)},
            {"peer_version", opt(h.peer_version)},
            {"protocol_compatible", opt(h.protocol_compatible)},
            {"introductions", h.introductions},
            {"price_offers", h.price_offers},
            {"features", h.connected ? json(h.features) : json(nullptr)},
            {"tls_group", opt(h.tls_group)},
            {"last_error", opt(h.last_error)},
            {"last_error_at", h.last_error_at ? json(static_cast<int64_t>(*h.last_error_at)) : json(nullptr)},
            {"next_attempt_at", h.next_attempt_at ? json(static_cast<int64_t>(*h.next_attempt_at)) : json(nullptr)}};
}

json toJson(const LinkAttempt& a) {
    json peer = nullptr;
    if (a.peer_card)
        peer = {{"node_id", a.peer_card->node_id}, {"name", a.peer_card->name},
                {"product_version", a.peer_card->product_version}, {"spki_sha256", a.peer_spki_sha256}};
    return {{"link_id", a.id},
            {"state", a.state},
            {"code", a.code ? json(*a.code) : json(nullptr)},
            {"peer", std::move(peer)},
            {"trust", a.trust}, {"peer_id", a.peer_id ? json(*a.peer_id) : json(nullptr)},
            {"expect_spki", a.expect_spki ? json(*a.expect_spki) : json(nullptr)},
            {"address", a.address.empty() ? json(nullptr) : json(a.address)},
            {"error", a.error.empty() ? json(nullptr) : json(a.error)},
            {"created_at", static_cast<int64_t>(a.created_at)},
            {"updated_at", static_cast<int64_t>(a.updated_at)}};
}

// ---- the service ----------------------------------------------------------------------------------------------------

LinkService::LinkService() : AsyncService("PeerLinks") {}

LinkService::~LinkService() {
    stop();
    shutdown();
}

void LinkService::shutdown() noexcept {
    try {
        // Transfers first: each stops within its client's cancellation slice, and holds no lock of this service.
        transfers_.shutdown([] {
            protocols::proxy::front::cancelAll();
            protocols::proxy::home::cancelAll();
        });
        {
            std::scoped_lock lock(attemptsMutex_);
            stopping_ = true;
        }
        attemptsCv_.notify_all();
        std::vector<std::future<void>> attempts;
        {
            std::scoped_lock lock(attemptsMutex_);
            attempts.swap(attemptThreads_);
        }
        for (auto& t : attempts) t.wait();
        (void)disconnectAll();
        std::shared_ptr<boost::asio::io_context> ioc;
        std::vector<std::thread> threads;
        {
            std::scoped_lock lock(mutex_);
            ioc = std::move(ioc_);
            threads.swap(ioThreads_);
        }
        if (!ioc) return;
        // The close frames get a moment to go out, then the io threads end.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        ioc->stop();
        for (auto& t : threads)
            if (t.joinable()) t.join();
        // Closed sessions can stay cached in the session manager with sockets on this context.
        if (protocols::ws::Session::liveCount() > 0) protocols::retainForProcessLifetime(std::move(ioc));
    } catch (const std::exception& e) {
        log::Registry::runtime()->error("[PeerLinks] Shutdown failed: {}", e.what());
    }
}

std::shared_ptr<LinkService> linkService() { return runtime::Manager::instance().getPeerLinkService(); }

void LinkService::ensureIo() {
    std::scoped_lock lock(mutex_);
    if (!router_) {
        router_ = std::make_shared<protocols::ws::Router>();
        protocols::ws::Handler::registerAllHandlers(router_);
    }
    if (ioc_) return;
    ioc_ = std::make_shared<boost::asio::io_context>();
    auto guard = std::make_shared<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>>(
        boost::asio::make_work_guard(*ioc_));
    for (unsigned i = 0; i < kIoThreads; ++i)
        ioThreads_.emplace_back([ctx = ioc_, guard] {
            for (;;) {
                try {
                    ctx->run();
                    return;
                } catch (const std::exception& e) {
                    log::Registry::runtime()->error("[PeerLinks] Unhandled exception in a handler: {}", e.what());
                }
            }
        });
}

std::shared_ptr<boost::asio::ssl::context> LinkService::clientTls() {
    const auto identity = vh::device::currentServerIdentity();
    if (!identity) throw std::runtime_error("the device listener has no server identity yet");
    std::scoped_lock lock(mutex_);
    // A rotated identity: new connections present the new certificate; open ones keep borrowing the old context.
    if (!clientTls_ || clientTlsSpki_ != identity->spkiHex()) {
        if (clientTls_) retiredClientTls_.push_back(clientTls_);
        clientTls_ = protocols::device::makeClientContext(*identity);
        clientTlsSpki_ = identity->spkiHex();
    }
    return clientTls_;
}

void LinkService::runLoop() {
    {
        std::scoped_lock lock(attemptsMutex_);
        stopping_ = false;
    }
    transfers_.resume();
    while (!shouldStop()) {
        try {
            tick();
        } catch (const std::exception& e) {
            log::Registry::runtime()->warn("[PeerLinks] {}", e.what());
        }
        std::unique_lock lock(mutex_);
        if (wakeRequested_) {
            wakeRequested_ = false;
            continue;
        }
        lock.unlock();
        lazySleep(kTick);
    }
    shutdown();
}

void LinkService::onStop() {}

void LinkService::wake() {
    std::scoped_lock lock(mutex_);
    wakeRequested_ = true;
    lastRowLoad_ = {};
}

void LinkService::tickForTesting() { tick(); }

void LinkService::tick() {
    // A server that has linked nothing: nothing to load, dial or ping (Peers::anyRecorded asks at most every 10 s).
    if (!db::query::peer::Peers::anyRecorded()) return;
    const auto now = SteadyClock::now();
    bool reload = false;
    {
        std::scoped_lock lock(mutex_);
        reload = now - lastRowLoad_ >= kRowReload;
    }
    if (reload) {
        auto rows = db::query::peer::Peers::listLive();
        std::scoped_lock lock(mutex_);
        rows_ = std::move(rows);
        lastRowLoad_ = now;
    }

    std::vector<Record> toDial;
    std::vector<std::shared_ptr<Connection>> toPing, stale;
    std::vector<std::shared_ptr<Rpc>> rpcs;
    {
        std::scoped_lock lock(mutex_);
        std::set<uint32_t> live, lowTrust;
        for (const auto& row : rows_) {
            if (row.api_only) lowTrust.insert(row.id);
            live.insert(row.id);
            auto& st = peers_[row.id];
            const bool connecting = std::ranges::any_of(connections_, [&](const auto& c) {
                return !c->closed && c->principal && c->principal->peer_id == row.id;
            });
            if (!st.active && !st.dialing && !connecting && now >= st.next_attempt) {
                st.dialing = true;
                toDial.push_back(row);
            }
        }
        for (const auto& c : connections_) {
            if (c->closed || !c->principal) continue;
            if (!c->principal->pairing && (!live.contains(c->principal->peer_id) ||
                lowTrust.contains(c->principal->peer_id) != c->principal->api_only)) stale.push_back(c);
            else if (c->hello && !c->ping_in_flight && now - c->last_ping >= kPingInterval) toPing.push_back(c);
            rpcs.push_back(c->rpc);
        }
        for (auto it = peers_.begin(); it != peers_.end();)
            it = live.contains(it->first) || it->second.dialing ? std::next(it) : peers_.erase(it);
    }
    for (const auto& r : rpcs) r->sweep(now);
    for (const auto& c : stale) c->session->close();  // unlinked meanwhile (by another process or a row edit)
    for (const auto& c : toPing) ping(c);
    for (const auto& row : toDial) dialPeer(row);
    if (paths::testMode) pollTestFetch();
    if (config::Registry::servicePolicy().discovery.price_autodiscovery) pairPricePublisher();
}

// The Tier B drill's request (tools/harness/vhh/drill_peers.py, test instances only): fetch one generation from a linked
// server with the real client, optionally broken off after `interrupt_at` bytes and resumed, into a file next to the
// request, and report what came back. Sealed bytes only: nothing is opened with a key.
void LinkService::pollTestFetch() {
    const char* dir = std::getenv("VH_TEST_FAULT_DIR");
    if (!dir) return;
    const std::filesystem::path base(dir);
    const auto request = base / "peer-object-fetch.json";
    const auto taken = base / "peer-object-fetch.taken";
    std::error_code ec;
    if (!std::filesystem::exists(request, ec)) return;
    std::filesystem::remove(taken, ec);
    std::filesystem::rename(request, taken, ec);
    if (ec) return;
    json ask;
    try {
        ask = vh::bounded_json::parse(vh::fs::ops::readFileToString(taken));
    } catch (const std::exception& e) {
        log::Registry::runtime()->warn("[PeerLinks] Ignored a malformed test fetch request: {}", e.what());
        return;
    }
    (void)transfers_.spawn([this, ask, base] {
        constexpr uint64_t kMaxBytes = 64ull * 1024 * 1024;
        json report = {{"ok", false}};
        std::vector<uint8_t> body;
        try {
            const auto row = db::query::peer::Peers::liveByNodeId(ask.at("peer_node").get<std::string>());
            if (!row || row->api_only) throw std::runtime_error("no full link to that node");
            const auto vault = vl::keykit::fromBase32(ask.at("vault_uid").get<std::string>());
            const auto object = vl::keykit::fromBase32(ask.at("object_uid").get<std::string>());
            if (!vault || !object) throw std::runtime_error("malformed uid");
            const object::Address what{.vault = *vault, .object = *object,
                                       .generation = ask.at("generation").get<std::string>()};
            const auto interruptAt = ask.value("interrupt_at", uint64_t{0});
            bool stop = false;
            bool interrupting = false;
            object::FetchOptions options;
            options.tls = clientTls();
            options.deadline = SteadyClock::now() + std::chrono::minutes(2);
            options.cancelled = [&] { return stop || transfers_.stopping(); };
            const object::Sink sink = [&](const std::span<const uint8_t> bytes) {
                if (body.size() + bytes.size() > kMaxBytes) throw std::runtime_error("larger than a drill fetch takes");
                body.insert(body.end(), bytes.begin(), bytes.end());
                if (interrupting && body.size() >= interruptAt) stop = true;
            };
            json attempts = json::array();
            for (int i = 0; i < 4; ++i) {
                interrupting = interruptAt > 0 && body.size() < interruptAt;
                stop = false;
                options.offset = body.size();
                const auto r = object::fetch(*row, what, options, sink);
                attempts.push_back({{"offset", options.offset}, {"status", std::string(object::toString(r.status))},
                                    {"received", r.received}, {"total", r.total}, {"http_status", r.http_status},
                                    {"code", r.code}, {"error", r.error}});
                if (r.status == object::FetchStatus::Complete || r.status == object::FetchStatus::Refused ||
                    r.status == object::FetchStatus::Unreachable)
                    break;
                // The interruption asked for: keep exactly interrupt_at bytes, and resume from there.
                if (interrupting && body.size() > interruptAt) body.resize(interruptAt);
            }
            report = {{"ok", true}, {"attempts", attempts}, {"bytes", body.size()}};
            const auto outPath = base / "peer-object-fetch.bin";
            std::filesystem::remove(outPath);
            vh::fs::ops::writeFileExclusive(outPath, body);
        } catch (const std::exception& e) {
            report = {{"ok", false}, {"error", e.what()}};
        }
        try {
            const auto dumped = report.dump();
            const auto tmp = base / "peer-object-fetch.result.tmp";
            std::filesystem::remove(tmp);
            vh::fs::ops::writeFileExclusive(tmp, std::span(reinterpret_cast<const uint8_t*>(dumped.data()), dumped.size()));
            std::filesystem::rename(tmp, base / "peer-object-fetch.result.json");
        } catch (const std::exception& e) {
            log::Registry::runtime()->warn("[PeerLinks] Could not write the test fetch report: {}", e.what());
        }
    });
}

// ---- dialling -------------------------------------------------------------------------------------------------------

void LinkService::dialPeer(const Record& row) {
    dials_.fetch_add(1, std::memory_order_relaxed);
    if (row.endpoints.empty()) return dialFailed(row.id, "no endpoints known yet (the other server dials this one)");
    std::shared_ptr<boost::asio::ssl::context> tls;
    try {
        ensureIo();
        tls = clientTls();
    } catch (const std::exception& e) {
        return dialFailed(row.id, e.what());
    }

    // Tries each endpoint in turn (stored last good first); the first that answers with a pinned key wins.
    struct Chain : std::enable_shared_from_this<Chain> {
        LinkService* svc;
        Record row;
        std::shared_ptr<boost::asio::ssl::context> tls;
        std::size_t next = 0;
        std::string lastError;
        std::optional<dc::PublicKey> seen;

        void step() {
            if (next >= row.endpoints.size()) return svc->dialFailed(row.id, lastError);
            const auto endpoint = row.endpoints[next++];
            protocols::ws::client::DialOptions options{
                .host = endpoint.host, .port = endpoint.port, .target = "/ws", .tls = tls,
                .acceptCertificate = [self = shared_from_this()](X509* leaf) {
                    // The pin, or the key the peer announced; never the trust store.
                    auto key = pinnedKeyOf(self->row, leaf);
                    if (!key) return false;
                    self->seen = std::move(key);
                    return true;
                },
                .timeout = std::chrono::seconds(10), .userAgent = "vaulthalla-server"};
            protocols::ws::client::dial(*svc->ioc_, std::move(options),
                                        [self = shared_from_this(), endpoint](protocols::ws::client::DialResult r) {
                                            if (!r.transport) {
                                                self->lastError = toString(endpoint) + ": " + r.error;
                                                return self->step();
                                            }
                                            self->finish(std::move(r), endpoint);
                                        });
        }

        void finish(protocols::ws::client::DialResult r, const Endpoint& endpoint) {
            const auto hex = dc::toHex(seen->spkiSha256);
            if (hex != row.spki_sha256 && !db::query::peer::Peers::promoteNext(row.id, hex)) {
                lastError = toString(endpoint) + ": the announced key is no longer this link's";
                return step();
            }
            auto principal = std::make_shared<Principal>();
            principal->peer_id = row.id;
            principal->api_only = row.api_only;
            principal->node_id = row.node_id;
            principal->name = row.name;
            principal->spki = seen->spkiSha256;
            principal->spki_hex = hex;
            principal->spki_der = seen->spkiDer;
            principal->address = toString(endpoint);
            principal->inbound = false;
            // The endpoint that worked goes first next time.
            if (next > 1) {
                auto endpoints = row.endpoints;
                std::rotate(endpoints.begin(), endpoints.begin() + static_cast<std::ptrdiff_t>(next - 1),
                            endpoints.begin() + static_cast<std::ptrdiff_t>(next));
                try {
                    db::query::peer::Peers::setEndpoints(row.id, endpoints);
                } catch (const std::exception&) {
                }
            }
            svc->onDialed(row.id, std::move(r.transport), r.address, std::move(principal));
        }
    };
    auto chain = std::make_shared<Chain>();
    chain->svc = this;
    chain->row = row;
    chain->tls = std::move(tls);
    chain->step();
}

void LinkService::dialFailed(const uint32_t peerId, const std::string& why) {
    std::scoped_lock lock(mutex_);
    auto& st = peers_[peerId];
    st.dialing = false;
    const auto delay = concurrency::jitteredBackoff(st.attempt++, kBackoffFloor, kBackoffCap);
    st.next_attempt = SteadyClock::now() + delay;
    st.next_attempt_wall = wallNow() + std::chrono::duration_cast<std::chrono::seconds>(delay).count();
    if (st.last_error != why)
        log::Registry::runtime()->info("[PeerLinks] Cannot reach linked server {}: {} (retrying with backoff)", peerId, why);
    st.last_error = why;
    st.last_error_at = wallNow();
}

void LinkService::onDialed(const uint32_t peerId, std::shared_ptr<protocols::ws::TlsTransport> transport,
                           std::string address, std::shared_ptr<const Principal> principal) {
    (void)address;
    auto rpc = std::make_shared<Rpc>();
    std::shared_ptr<protocols::ws::Router> router;
    {
        std::scoped_lock lock(mutex_);
        router = router_;
        peers_[peerId].dialing = false;
    }
    auto session = std::make_shared<protocols::ws::Session>(router);
    auto conn = track(session, principal, rpc);
    conn->dialed_by = protocols::device::endpoints::nodeId();
    conn->tls_group = protocols::device::tls::negotiatedGroup(transport->ws.next_layer().native_handle());
    std::weak_ptr<Connection> weakConn = conn;
    protocols::ws::PeerHooks hooks;
    hooks.onResponse = [rpc](const json& frame) { return rpc->onResponse(frame); };
    hooks.onClose = [this, weakConn] {
        if (const auto c = weakConn.lock()) connectionClosed(c);
    };
    hooks.onOpen = [this, weakConn, rpc] {
        const auto c = weakConn.lock();
        if (!c) return;
        rpc->call(*c->session, "peer.hello", ownHello(), kRequestTimeout, [this, weakConn](std::optional<json> answer) {
            const auto conn = weakConn.lock();
            if (!conn) return;
            if (!answeredOk(answer)) {
                const auto code = answer ? errorCode(*answer) : std::string();
                // The other end kept the connection it dialled itself (the tie-break): nothing went wrong.
                if (code != "conflict")
                    dialFailed(conn->principal->peer_id, "peer.hello refused: " + (answer ? errorText(*answer) : "no answer"));
                conn->session->close();
                return;
            }
            const auto hello = dataOf(*answer);
            if (hello.value("node_id", "") != conn->principal->node_id) {
                dialFailed(conn->principal->peer_id, "the server at this address is another node than the one linked");
                conn->session->close();
                return;
            }
            {
                std::scoped_lock lock(mutex_);
                conn->hello = true;
                conn->peer_protocol = hello.value("peer_protocol", 0u);
                conn->peer_version = hello.value("product_version", "");
                conn->peer_features = featuresFrom(hello);
                conn->services.clear();
                conn->scraper.reset();
                conn->suggestions.clear();
                conn->introductionAddress.clear();
            }
            try {
                db::query::peer::Peers::recordHello(conn->principal->peer_id, conn->peer_protocol, conn->peer_version);
            } catch (const std::exception& e) {
                log::Registry::runtime()->debug("[PeerLinks] Could not record a hello: {}", e.what());
            }
            if (!adopt(conn)) return;
            // Where this server can be reached, and where the other one says it can.
            conn->rpc->call(*conn->session, "peer.endpoints", json{{"endpoints", ownEndpoints()}}, kRequestTimeout,
                            [weakConn](std::optional<json> reply) {
                                const auto c = weakConn.lock();
                                if (!c || !answeredOk(reply)) return;
                                try {
                                    auto advertised = endpointsFromJson(dataOf(*reply).value("endpoints", json::array()));
                                    // The endpoint this connection used stays first (last good).
                                    if (const auto used = parseAddress(c->principal->address, 0)) {
                                        std::erase_if(advertised, [&](const Endpoint& e) {
                                            return e.host == used->host && e.port == used->port;
                                        });
                                        advertised.insert(advertised.begin(), *used);
                                    }
                                    if (advertised.size() > kMaxEndpoints) advertised.resize(kMaxEndpoints);
                                    db::query::peer::Peers::setEndpoints(c->principal->peer_id, advertised);
                                } catch (const std::exception& e) {
                                    log::Registry::runtime()->debug("[PeerLinks] Ignored an advertisement: {}", e.what());
                                }
                            });
        });
    };
    session->attachPeer(std::move(transport), std::move(principal), std::move(hooks));
}

std::shared_ptr<LinkService::Connection> LinkService::track(std::shared_ptr<protocols::ws::Session> session,
                                                            std::shared_ptr<const Principal> principal,
                                                            std::shared_ptr<Rpc> rpc) {
    auto conn = std::make_shared<Connection>();
    conn->session = std::move(session);
    conn->principal = std::move(principal);
    conn->rpc = std::move(rpc);
    std::scoped_lock lock(mutex_);
    connections_.push_back(conn);
    return conn;
}

void LinkService::acceptInbound(std::shared_ptr<protocols::ws::TlsTransport> transport, const RequestType& request,
                                std::shared_ptr<const Principal> principal,
                                std::unique_ptr<protocols::ws::ConnectionSlot> slot) {
    ensureIo();
    std::shared_ptr<protocols::ws::Router> router;
    {
        std::scoped_lock lock(mutex_);
        router = router_;
    }
    auto rpc = std::make_shared<Rpc>();
    auto session = std::make_shared<protocols::ws::Session>(router);
    session->holdConnectionSlot(std::move(slot));
    auto conn = track(session, principal, rpc);
    conn->dialed_by = principal->node_id;
    conn->tls_group = protocols::device::tls::negotiatedGroup(transport->ws.next_layer().native_handle());
    std::weak_ptr<Connection> weakConn = conn;
    protocols::ws::PeerHooks hooks;
    hooks.onResponse = [rpc](const json& frame) { return rpc->onResponse(frame); };
    hooks.onClose = [this, weakConn] {
        if (const auto c = weakConn.lock()) connectionClosed(c);
    };
    session->acceptPeer(std::move(transport), request, std::move(principal), std::move(hooks));
}

namespace link_up_observer {

std::mutex& mutex() {
    static std::mutex m;
    return m;
}
std::shared_ptr<const LinkService::LinkUpObserver>& current() {
    static std::shared_ptr<const LinkService::LinkUpObserver> o;
    return o;
}

}

void LinkService::setLinkUpObserver(LinkUpObserver observer) {
    std::scoped_lock lock(link_up_observer::mutex());
    link_up_observer::current() =
        observer ? std::make_shared<const LinkUpObserver>(std::move(observer)) : std::shared_ptr<const LinkUpObserver>{};
}

bool LinkService::hasLinkUpObserver() {
    std::scoped_lock lock(link_up_observer::mutex());
    return static_cast<bool>(link_up_observer::current());
}

bool LinkService::adopt(const std::shared_ptr<Connection>& conn) {
    std::shared_ptr<Connection> loser;
    bool kept = true;
    bool up = false;
    {
        std::scoped_lock lock(mutex_);
        if (conn->closed) return false;
        auto& st = peers_[conn->principal->peer_id];
        if (st.active && st.active != conn && !st.active->closed) {
            const auto own = protocols::device::endpoints::nodeId();
            const auto lower = std::min(own, conn->principal->node_id);
            // Both ends apply the same rule, so both keep the same connection: the one the lower node id dialled; a
            // newer connection from the same dialler replaces the older (it reconnected).
            kept = conn->dialed_by == st.active->dialed_by || conn->dialed_by == lower;
            loser = kept ? st.active : conn;
            if (kept) st.active = conn;
        } else if (st.active != conn) {
            st.active = conn;
            up = true;
        }
        if (kept) {
            // Discover on the first tick without waiting a full heartbeat interval.
            if (up && conn->discovers()) conn->last_ping = SteadyClock::now() - kPingInterval;
            st.attempt = 0;
            st.last_error.reset();
            st.next_attempt_wall.reset();
        }
    }
    if (loser) loser->session->closeAfterReply();
    // The write gate of the vaults this server holds as that server's copies (mirror::access): the link is up.
    if (kept && !conn->principal->api_only) vh::mirror::access::linkChanged(conn->principal->peer_id, true);
    if (up) auditConnection(conn->principal->peer_id, conn->principal->node_id, true, conn->principal->address);
    if (kept && !conn->principal->api_only) {
        std::shared_ptr<const LinkUpObserver> observer;
        {
            std::scoped_lock lock(link_up_observer::mutex());
            observer = link_up_observer::current();
        }
        if (observer) try {
                (*observer)(conn->principal->peer_id);
            } catch (const std::exception& e) {
                log::Registry::runtime()->warn("[PeerLinks] A link-up observer failed: {}", e.what());
            }
        offerProxy(conn->principal->peer_id);
    }
    return kept;
}

void LinkService::connectionClosed(const std::shared_ptr<Connection>& conn) {
    bool down = false;
    {
        std::scoped_lock lock(mutex_);
        conn->closed = true;
        std::erase(connections_, conn);
        if (conn->principal && !conn->principal->pairing)
            if (const auto it = peers_.find(conn->principal->peer_id); it != peers_.end() && it->second.active == conn) {
                it->second.active.reset();
                it->second.next_attempt = SteadyClock::now();  // dial again at once (then with backoff)
                down = true;
            }
    }
    conn->rpc->failAll();
    if (down && !conn->principal->api_only) vh::mirror::access::linkChanged(conn->principal->peer_id, false);
    if (down) auditConnection(conn->principal->peer_id, conn->principal->node_id, false, conn->principal->address);
}

void LinkService::auditConnection(const uint32_t peerId, const std::string& nodeId, const bool up,
                                  const std::string& detail) {
    {
        std::scoped_lock lock(mutex_);
        auto& st = peers_[peerId];
        const auto now = SteadyClock::now();
        // peer.connection: at most one per minute per peer (a flapping link must not flood the trail).
        if (st.last_audit != SteadyClock::time_point{} && now - st.last_audit < kAuditEvery) return;
        st.last_audit = now;
    }
    audit::record({.action = "peer.connection", .outcome = audit::Outcome::Info,
                   .details = {{"peer", peerId}, {"node_id", nodeId}, {"state", up ? "up" : "down"}}},
                  fmt::format("[peer] the link to server {} is {} ({})", nodeId, up ? "up" : "down", detail));
}

void LinkService::ping(const std::shared_ptr<Connection>& conn) {
    {
        std::scoped_lock lock(mutex_);
        conn->ping_in_flight = true;
        conn->last_ping = SteadyClock::now();
    }
    const auto sent = SteadyClock::now();
    std::weak_ptr<Connection> weakConn = conn;
    conn->rpc->call(*conn->session, "peer.ping", json::object(), kPingTimeout, [this, weakConn, sent](std::optional<json> a) {
        const auto c = weakConn.lock();
        if (!c) return;
        bool dead = false, touch = false, discovered = false;
        {
            std::scoped_lock lock(mutex_);
            c->ping_in_flight = false;
            if (answeredOk(a)) {
                c->missed = 0;
                const auto data = a->find("data");
                const bool empty = c->services.empty();
                const auto previous = c->scraper;
                c->services = c->discovers() && data != a->end()
                                  ? discovery::received(*data, config::Registry::servicePolicy(), sent)
                                  : discovery::Routes{};
                const auto identity = vh::device::currentServerIdentity();
                auto binding = c->exchangesPublishers() && data != a->end()
                               ? prices::publisher(*data, c->services) : std::nullopt;
                discovered = binding != c->publisher;
                c->publisher = std::move(binding);
                c->referrals = identity && c->exchangesPublishers() && data != a->end() &&
                                       config::Registry::servicePolicy().discovery.price_autodiscovery
                               ? prices::referrals(*data, c->services, c->principal->spki_hex, identity->spkiHex(), sent)
                               : prices::Referrals{};
                c->scraper = c->coordinatesPrices() && data != a->end()
                                 ? prices::scraper(*data, c->services, sent) : std::nullopt;
                c->introductionAddress.clear();
                c->suggestions.clear();
                if (c->introduces() && data != a->end()) {
                    if (c->scraper && data->contains("introduction_address") && data->at("introduction_address").is_string()) {
                        const auto& address = data->at("introduction_address").get_ref<const std::string&>();
                        if (prices::validIntroduction(address)) c->introductionAddress = address;
                    }
                    c->suggestions = prices::introductions(*data, c->services, sent);
                }
                discovered = discovered || (empty && !c->services.empty() && c->carriesPrices()) ||
                             (c->scraper && (!previous || previous->publisher != c->scraper->publisher ||
                                             previous->until <= sent));
                c->rtt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - sent).count();
                touch = SteadyClock::now() - c->last_touch >= kTouchEvery;
                if (touch) c->last_touch = SteadyClock::now();
            } else {
                dead = ++c->missed >= kMaxMissedPings;
            }
        }
        if (discovered) storage::s3::pricing::notifyPriceRoutesChanged();
        if (touch) {
            try {
                db::query::peer::Peers::touch(c->principal->peer_id);
            } catch (const std::exception&) {
            }
        }
        if (dead) {
            log::Registry::runtime()->info("[PeerLinks] Linked server {} missed {} pings: closing the link", c->principal->node_id,
                                           kMaxMissedPings);
            c->session->close();
        }
    });
}

// ---- the wire -------------------------------------------------------------------------------------------------------

json LinkService::ownHello() {
    return {{"node_id", protocols::device::endpoints::nodeId()},
            {"name", keys::serverName()},
            {"peer_protocol", kPeerProtocol},
            {"product_version", VH_VERSION},
            {"features", ownFeatures()}};
}

std::vector<std::string> ownFeatures() {
    return {std::string(kFeatureOpaqueCopy), std::string(kFeatureOpaqueClaim), std::string(kFeatureOpaqueClaimKit),
            std::string(kFeatureOpaqueKeepCopy), std::string(kFeatureOpaqueRetention),
            std::string(kFeatureMirrorRetention), std::string(kFeatureDiscovery), std::string(kFeaturePriceArtifact),
            std::string(kFeaturePriceStandby), std::string(kFeatureIntroductions), std::string(kFeaturePublishers), std::string(kFeatureProxyMirror)};
}

std::vector<std::string> featuresFrom(const json& hello) {
    std::vector<std::string> out;
    if (!hello.is_object()) return out;
    const auto it = hello.find("features");
    if (it == hello.end() || !it->is_array()) return out;
    for (const auto& f : *it) {
        if (out.size() >= kMaxPeerFeatures) break;
        if (!f.is_string()) continue;
        const auto& name = f.get_ref<const std::string&>();
        if (name.empty() || name.size() > 32 ||
            !std::ranges::all_of(name, [](const unsigned char c) {
                return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
            }))
            continue;
        if (std::ranges::find(out, name) == out.end()) out.push_back(name);
    }
    return out;
}

json LinkService::ownEndpoints() {
    std::vector<Endpoint> out;
    for (const auto& c : protocols::device::endpoints::current().candidates)
        out.push_back(Endpoint{.host = c.host, .port = c.port, .kind = std::string(protocols::device::endpoints::to_string(c.kind))});
    if (out.size() > kMaxEndpoints) out.resize(kMaxEndpoints);
    return toJson(out);
}

json LinkService::helloReceived(const std::shared_ptr<protocols::ws::Session>& session, const json& payload) {
    const auto& principal = session->peerPrincipal();
    if (!principal) throw ops::Denied("not a linked server's session");
    if (!payload.is_object() || payload.value("node_id", "") != principal->node_id)
        throw ops::Invalid("peer.hello names another node than the one linked");
    const auto protocol = payload.contains("peer_protocol") && payload.at("peer_protocol").is_number_integer() &&
                                  payload.at("peer_protocol").get<int64_t>() >= 1 &&
                                  payload.at("peer_protocol").get<int64_t>() <= 65535
                              ? static_cast<uint32_t>(payload.at("peer_protocol").get<int64_t>())
                              : 0u;
    std::string version = payload.value("product_version", "");
    if (version.size() > 64 || !std::ranges::all_of(version, [](const unsigned char c) { return c >= 0x20 && c < 0x7f; }))
        version.clear();
    if (protocol < 1 || protocol > 65535) throw ops::Invalid("peer.hello needs peer_protocol (1-65535)");
    db::query::peer::Peers::recordHello(principal->peer_id, protocol, version);

    std::shared_ptr<Connection> conn;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& c : connections_)
            if (c->session == session) conn = c;
        if (conn) {
            conn->hello = true;
            conn->peer_protocol = protocol;
            conn->peer_version = version;
            conn->peer_features = featuresFrom(payload);
            conn->services.clear();
            conn->scraper.reset();
            conn->suggestions.clear();
            conn->introductionAddress.clear();
        }
    }
    if (!conn) throw ops::Conflict("this connection is closing");
    if (!adopt(conn)) {
        session->closeAfterReply();
        throw ops::Conflict("this link already has a connection: the one the lower node id dialled is kept");
    }
    return ownHello();
}

// A local route to the TLS key is mandatory at both endpoints. Never take a distance or a
// policy decision from peer.pair.request. Look up current grants again before committing.
bool LinkService::allowsPricePair(const std::string& spki, const std::string& address) const {
    const auto policy = config::Registry::servicePolicy();
    const bool accepting = address.empty();
    const auto permission = accepting ? PricePermission::Accept : PricePermission::Request;
    const auto identity = vh::device::currentServerIdentity();
    if (!identity || identity->spkiHex() == spki || !policy.discovery.price_autodiscovery ||
        !policy.discovery.price_max_hops || !policy.discovery.price_pair_max_hops) return false;
    std::vector<std::pair<uint32_t, prices::Referral>> matches;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [id, state] : peers_) {
            const auto& c = state.active;
            if (!c || c->missed || !c->exchangesPublishers()) continue;
            for (const auto& r : c->referrals)
                if (r.spki == spki && r.hops >= 2 && r.hops <= r.limit && r.until > SteadyClock::now() &&
                    (accepting || (r.address == address && !r.publisher.empty() && r.hops <= policy.discovery.price_max_hops)))
                    matches.emplace_back(id, r);
        }
    }
    for (const auto& [id, r] : matches) {
        const auto via = db::query::peer::Peers::byId(id);
        if (!via || r.hops > priceRadius(*via, policy, permission) || (accepting && !via->introduction_address)) continue;
        std::scoped_lock lock(mutex_);
        const auto it = peers_.find(id);
        if (it == peers_.end()) continue;
        const auto& c = it->second.active;
        if (c && !c->missed && c->exchangesPublishers() &&
            std::ranges::any_of(c->referrals, [&](const auto& live) {
                return live.spki == spki && live.hops == r.hops && live.address == r.address &&
                       live.publisher == r.publisher && live.hops <= live.limit && live.until > SteadyClock::now();
            })) return true;
    }
    return false;
}

void LinkService::pairPricePublisher() {
    const auto policy = config::Registry::servicePolicy();
    const auto at = SteadyClock::now();
    std::optional<prices::Referral> best;
    {
        std::scoped_lock lock(mutex_);
        if (at < nextPricePair_ || !policy.discovery.price_max_hops) return;
        nextPricePair_ = at + std::chrono::seconds(5);
        std::erase_if(priceRetry_, [&](const auto& item) { return item.second <= at; });
        for (const auto& via : rows_) {
            const auto radius = priceRadius(via, policy, PricePermission::Request);
            const auto it = peers_.find(via.id);
            if (radius < 2 || it == peers_.end()) continue;
            const auto& c = it->second.active;
            if (!c || c->missed || !c->exchangesPublishers()) continue;
            for (const auto& r : c->referrals) {
                if (r.address.empty() || r.hops < 2 || r.hops > std::min(radius, policy.discovery.price_max_hops) ||
                    r.until <= at || priceRetry_.contains(r.spki) ||
                    std::ranges::any_of(rows_, [&](const auto& row) { return row.spki_sha256 == r.spki; })) continue;
                if (!best || std::tie(r.hops, r.spki) < std::tie(best->hops, best->spki)) best = r;
            }
        }
        if (!best) return;
        nextPricePair_ = at + std::chrono::minutes(1);
        priceRetry_[best->spki] = at + std::chrono::minutes(10);
    }
    const auto endpoint = parseAddress(best->address, 0);
    if (!endpoint || !allowsPricePair(best->spki, best->address) || db::query::peer::Peers::spkiKnown(best->spki) ||
        db::query::device::Devices::spkiKnown(best->spki)) return;
    try {
        (void)startLink(0, {*endpoint}, best->spki, "price_policy", "api");
    } catch (const ops::Denied&) {
        // A live grant was withdrawn between selection and the final check.
    }
}

std::string LinkService::pricePublisher(const std::string& publisher) const {
    const auto policy = config::Registry::servicePolicy();
    if (storage::s3::pricing::pricingPolicyBlocker(policy.pricing)) return {};
    const auto at = SteadyClock::now();
    std::scoped_lock lock(mutex_);
    for (const auto& [_, state] : peers_) {
        if (const auto& c = state.active; c && c->publisher && c->publisher->id == publisher) {
            for (const auto& route : c->services) {
                if (route.publisher != publisher) continue;
                auto key = c->publisherKey(route, policy, rows_, at);
                if (!key.empty()) return key;
            }
        }
    }
    return {};
}

std::vector<std::string> LinkService::preferredScrapers(const std::string& localPublisher) const {
    std::vector<std::string> publishers;
    const auto policy = config::Registry::servicePolicy();
    if (!policy.discovery.accept_max_hops || !policy.pricing.enabled ||
        policy.pricing.source_policy == config::PricingSourcePolicy::Undecided) return publishers;
    const auto now = SteadyClock::now();
    std::scoped_lock lock(mutex_);
    for (const auto& [_, state] : peers_) {
        const auto& conn = state.active;
        if (conn && conn->coordinatesPrices() && conn->scraper &&
            conn->verifiedDirectPublisher == conn->scraper->publisher &&
            prices::outranks(*conn->scraper, localPublisher, startedAt_, now))
            publishers.push_back(conn->scraper->publisher);
    }
    return publishers;
}

json LinkService::servicesFor(const std::shared_ptr<protocols::ws::Session>& session, json& ping) const {
    if (!session || !session->peerPrincipal()) return nullptr;
    const auto recipient = session->peerPrincipal()->peer_id;
    const auto policy = config::Registry::servicePolicy();
    const auto now = std::chrono::system_clock::now();
    discovery::Advertisement ad(policy, SteadyClock::now());
    std::scoped_lock lock(mutex_);
    const auto it = peers_.find(recipient);
    if (it == peers_.end() || !it->second.active || it->second.active->session != session ||
        !it->second.active->discovers()) return nullptr;
    if (!policy.discovery.max_hops || !policy.pricing.enabled ||
        policy.pricing.source_policy == config::PricingSourcePolicy::Undecided) return json::array();
    const auto offers = storage::s3::pricing::priceBundleOffers();
    for (const auto& [publisher, expires] : offers)
        ad.local(publisher, std::chrono::duration_cast<std::chrono::seconds>(expires - now));
    if (it->second.active->coordinatesPrices()) {
        const auto bot = storage::s3::pricing::managedPriceBotStatus();
        const auto own = storage::s3::pricing::nodePublisherTrust();
        if (bot.state == "running" && bot.health_status == "ok" && bot.publish_error.empty() && own.usable() &&
            !own.key_ids.empty() && offers.contains(own.key_ids.front()) && offers.at(own.key_ids.front()) > now)
            ping["price_scraper"] = {{"publisher_id", own.key_ids.front()}, {"started_at", startedAt_}};
    }
    // Split horizon: never announce a route back to the neighbor from which we learned it.
    for (const auto& [id, st] : peers_)
        if (id != recipient && st.active && st.active->discovers()) ad.relay(st.active->services);
    auto services = ad.services();
    const auto& receiver = *it->second.active;
    if (receiver.exchangesPublishers()) {
        const auto own = storage::s3::pricing::nodePublisherTrust();
        const auto at = SteadyClock::now();
        const bool local = own.usable() && !own.key_ids.empty() && offers.contains(own.key_ids.front()) &&
                           offers.at(own.key_ids.front()) > now;
        constexpr std::string_view header = "-----BEGIN PUBLIC KEY-----\n";
        if (local &&
            own.keys_pem.front().starts_with(header) && own.keys_pem.front().size() >= header.size() + 60)
            ping["price_publisher"] = own.keys_pem.front().substr(header.size(), 60);
        const auto row = std::ranges::find(rows_, recipient, &Record::id);
        const auto identity = vh::device::currentServerIdentity();
        if (row != rows_.end() && identity && policy.discovery.price_autodiscovery) {
            auto pairs = json::array();
            const auto receive = priceRadius(*row, policy, PricePermission::Accept);
            const auto request = priceRadius(*row, policy, PricePermission::Request);
            const auto relay = priceRadius(*row, policy, PricePermission::Relay);
            // A cache can offer a direct path to an upstream artifact. Its signer still needs
            // independent authorization. Only this node's own key can appear in price_publisher.
            std::string offered;
            if (local) offered = own.key_ids.front();
            else for (const auto& [id, expiry] : offers) {
                if (expiry > now && (offered.empty() || id < offered)) offered = id;
            }
            const bool publish = receive >= 2 && row->introduction_address && !offered.empty();
            if (publish || request >= 2) {
                const auto limit = publish ? receive : request;
                pairs.push_back(prices::forward({identity->spkiHex(), publish ? *row->introduction_address : "",
                    publish ? offered : "", 0, limit, at + std::chrono::seconds(90)}, limit, at));
            }
            std::set<std::string> seen{identity->spkiHex(), receiver.principal->spki_hex};
            if (relay >= 2) for (const auto& via : rows_) {
                if (via.id == recipient || pairs.size() >= discovery::kMaxOffers) continue;
                const auto limit = std::min(relay, priceRadius(via, policy, PricePermission::Relay));
                const auto upstream = peers_.find(via.id);
                if (!limit || upstream == peers_.end()) continue;
                const auto& source = upstream->second.active;
                if (!source || source->missed || !source->exchangesPublishers()) continue;
                for (const auto& intro : source->referrals) {
                    if (pairs.size() >= discovery::kMaxOffers) break;
                    auto item = prices::forward(intro, limit, at);
                    if (!item.is_null() && seen.insert(intro.spki).second) pairs.push_back(std::move(item));
                }
            }
            if (!pairs.empty()) ping["price_pairs"] = std::move(pairs);
        }
    }
    if (!receiver.introduces() || policy.discovery.max_hops < 2) return services;
    if (ping.contains("price_scraper")) {
        const auto row = std::ranges::find(rows_, recipient, &Record::id);
        if (row != rows_.end() && row->introduction_address)
            ping["introduction_address"] = *row->introduction_address;
    }

    // Only introduce two live scrapers. Match the exact two-hop service being announced here.
    const auto at = SteadyClock::now();
    if (receiver.missed || !receiver.scraper || receiver.scraper->until <= at) return services;
    for (const auto& offer : services) {
        if (offer.at("hops") != 2 || offer.at("publisher_id") == receiver.scraper->publisher) continue;
        for (const auto& [id, st] : peers_) {
            const auto& c = st.active;
            if (id == recipient || !c || c->missed || !c->introduces() || !c->scraper || c->introductionAddress.empty() ||
                offer.at("publisher_id") != c->scraper->publisher) continue;
            const auto ttl = std::chrono::duration_cast<std::chrono::seconds>(c->scraper->until - at).count();
            if (ttl < 1 || !std::ranges::any_of(c->services, [&](const auto& route) {
                    return route.hops == 1 && route.max_hops >= 2 && route.publisher == c->scraper->publisher;
                })) continue;
            ping["price_introductions"].push_back({{"publisher_id", c->scraper->publisher},
                                                   {"address", c->introductionAddress}, {"valid_for_seconds", ttl}});
            break;
        }
    }
    return services;
}

std::optional<bool> LinkService::acquirePrices(const prices::Selection& selection) {
    using namespace std::chrono_literals;
    const auto policy = config::Registry::servicePolicy();
    if (!policy.discovery.accept_max_hops || !policy.discovery.price_max_hops || selection.targets.empty() || policy.pricing != selection.store.config())
        return std::nullopt;
    const auto now = SteadyClock::now();
    const auto deadline = now + 30s;
    std::vector<prices::Path> paths;
    std::map<uint32_t, std::shared_ptr<Connection>> connections;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [id, state] : peers_) {
            const auto& c = state.active;
            if (!c || !c->carriesPrices() || c->missed || c->services.empty()) continue;
            connections.emplace(id, c);
            for (const auto& route : c->services)
                paths.push_back({id, route, std::chrono::duration_cast<std::chrono::seconds>(now - c->opened),
                                 c->rtt_ms.value_or(INT64_MAX)});
        }
    }
    bool attempted = false;
    for (const auto& path : prices::rank(std::move(paths), selection, policy.discovery, now)) {
        if (SteadyClock::now() >= deadline || transfers_.stopping() || selection.cancelled()) break;
        const auto& conn = connections.at(path.peer);
        const auto& route = path.route;
        const auto live = [&] {
            const auto current = config::Registry::servicePolicy();
            if (current.pricing != policy.pricing || current.discovery != policy.discovery ||
                transfers_.stopping() || selection.cancelled()) return false;
            std::scoped_lock lock(mutex_);
            const auto it = peers_.find(path.peer);
            if (it == peers_.end() || it->second.active != conn || !conn->carriesPrices() || conn->missed) return false;
            return std::ranges::any_of(conn->services, [&](const auto& offer) {
                return offer.publisher == route.publisher && offer.hops == route.hops && offer.until > SteadyClock::now();
            });
        };
        if (!live()) continue;
        auto slot = transfers_.acquire(path.peer, TransferPriority::Background, SteadyClock::now());
        if (!slot) continue;
        attempted = true;
        const auto until = std::min(deadline, SteadyClock::now() + 10s);
        try {
            const prices::Request request{route.publisher, 1, route.hops, 0};
            const auto artifact = prices::fetch(selection.store, request, [&](json payload) -> json {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - SteadyClock::now());
                if (left.count() <= 0 || !live()) return nullptr;
                const auto answer = callAndWait(*conn->rpc, *conn->session, prices::kCommand, std::move(payload),
                                                left, &transfers_, selection.cancelled);
                return answeredOk(answer) ? dataOf(*answer) : json(nullptr);
            });
            if (artifact && live() && selection.store.acceptPeerCatalog(route.publisher, artifact->bytes, selection.targets)) {
                if (route.hops == 1) {
                    std::scoped_lock lock(mutex_);
                    conn->verifiedDirectPublisher = route.publisher;
                }
                return true;
            }
        } catch (const std::exception&) {
            // A malformed answer disables this path for the rest of this pass, never the next candidate.
        }
        if (route.hops == 1) {
            std::scoped_lock lock(mutex_);
            if (conn->verifiedDirectPublisher == route.publisher) conn->verifiedDirectPublisher.clear();
        }
    }
    if (!attempted) return std::nullopt;
    return false;
}

// One entry per independently trusted publisher. A cache hit still needs the same live route and budget.
// A concurrent fill, including a cycle back to this node, fails immediately instead of waiting on itself.
struct LinkService::PriceCache {
    std::mutex mutex;
    explicit PriceCache(const std::shared_ptr<prices::Store>& owner) : store(owner) {}
    const std::weak_ptr<prices::Store> store;
    std::shared_ptr<const prices::Artifact> artifact;
    std::optional<std::filesystem::path> local;
    std::weak_ptr<Connection> upstream;
    uint32_t distance{};
    uint32_t ceiling{};
};

json LinkService::priceChunk(const std::shared_ptr<protocols::ws::Session>& session, const prices::Request& request) {
    if (!session || !session->peerPrincipal()) return nullptr;
    const auto recipient = session->peerPrincipal()->peer_id;
    const auto policy = config::Registry::servicePolicy();
    if (request.hops > policy.discovery.max_hops) return nullptr;
    const auto authorized = [&] {  // under mutex_
        const auto it = peers_.find(recipient);
        return it != peers_.end() && it->second.active && it->second.active->session == session &&
               it->second.active->carriesPrices() && !transfers_.stopping();
    };
    {
        std::scoped_lock lock(mutex_);
        if (!authorized()) return nullptr;
    }
    const auto store = storage::s3::pricing::sharedPriceCatalog();
    if (store->config() != policy.pricing || !store->permitsArtifact(request.publisher)) return nullptr;
    std::shared_ptr<PriceCache> cache;
    {
        std::scoped_lock lock(mutex_);
        std::erase_if(priceCache_, [&](const auto& entry) {
            return entry.second->store.lock() != store;
        });
        auto& entry = priceCache_[request.publisher];
        if (!entry) entry = std::make_shared<PriceCache>(store);
        cache = entry;
    }
    std::unique_lock filling(cache->mutex, std::try_to_lock);
    if (!filling) return nullptr;
    const auto path = store->cachedBundlePath(request.publisher);
    const bool current = cache->artifact && store->currentArtifact(*cache->artifact);
    std::shared_ptr<const prices::Artifact> artifact;
    if (path) artifact = current && cache->local == path ? cache->artifact : store->localArtifact(request.publisher);
    std::shared_ptr<Connection> upstream;
    discovery::Route route{};
    const auto live = [&] {
        const auto latest = config::Registry::servicePolicy();
        if (latest.discovery != policy.discovery || latest.pricing != policy.pricing) return false;
        std::scoped_lock lock(mutex_);
        if (!authorized()) return false;
        if (!upstream) return true;
        const auto it = peers_.find(upstream->principal->peer_id);
        if (it == peers_.end() || it->second.active != upstream || !upstream->carriesPrices()) return false;
        return std::ranges::any_of(upstream->services, [&](const auto& offer) {
            return offer.hops == route.hops && request.permits(offer, latest.discovery, SteadyClock::now());
        });
    };
    if (!artifact) {
        // Follow one advertised link. No fan-out, retries, cloud fetch or echo to the asking link.
        {
            std::scoped_lock lock(mutex_);
            for (const auto& [id, state] : peers_) {
                if (id == recipient || !state.active || !state.active->carriesPrices()) continue;
                for (const auto& offer : state.active->services) {
                    if (!request.permits(offer, policy.discovery, SteadyClock::now())) continue;
                    if (upstream && route.hops <= offer.hops) continue;
                    upstream = state.active;
                    route = offer;
                }
            }
        }
        if (!upstream) return nullptr;
        if (current && !cache->local && cache->upstream.lock() == upstream && cache->distance == route.hops &&
            request.hops + route.hops <= cache->ceiling) {
            artifact = cache->artifact;
        } else {
            auto slot = transfers_.acquire(upstream->principal->peer_id, TransferPriority::Background, SteadyClock::now());
            if (!slot) return nullptr;
            const auto deadline = SteadyClock::now() + std::chrono::seconds(30);
            const prices::Request next{request.publisher, request.hops + 1, request.hops + route.hops, 0};
            artifact = prices::fetch(*store, next, [&](json payload) -> json {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - SteadyClock::now());
                if (left.count() <= 0 || !live()) return nullptr;
                const auto answer = callAndWait(*upstream->rpc, *upstream->session, prices::kCommand,
                                                std::move(payload), left, &transfers_);
                return answeredOk(answer) ? dataOf(*answer) : json(nullptr);
            });
        }
    }
    if (!artifact || !live() || storage::s3::pricing::sharedPriceCatalog() != store ||
        !store->currentArtifact(*artifact)) return nullptr;
    if (cache->artifact != artifact) {
        if (cache->artifact && storage::s3::pricing::catalogOlderThan(artifact->catalog, cache->artifact->catalog))
            return nullptr;
        cache->artifact = artifact;
        cache->local = upstream ? std::nullopt : path;
        cache->upstream = upstream;
        cache->distance = route.hops;
        cache->ceiling = route.max_hops;
    }
    return prices::chunk(*artifact, request.offset);
}

json LinkService::endpointsReceived(const std::shared_ptr<protocols::ws::Session>& session, const json& payload) {
    const auto& principal = session->peerPrincipal();
    if (!principal) throw ops::Denied("not a linked server's session");
    if (!payload.is_object() || !payload.contains("endpoints")) throw ops::Invalid("endpoints is required");
    auto advertised = endpointsFromJson(payload.at("endpoints"));
    db::query::peer::Peers::setEndpoints(principal->peer_id, advertised);
    return {{"endpoints", ownEndpoints()}};
}

// ---- management -----------------------------------------------------------------------------------------------------

Health LinkService::health(const uint32_t peerId) const {
    Health h;
    std::scoped_lock lock(mutex_);
    const auto it = peers_.find(peerId);
    if (it == peers_.end()) return h;
    const auto& st = it->second;
    if (st.active && !st.active->closed) {
        const auto& c = *st.active;
        h.connected = true;
        h.since = c.opened_wall;
        h.dialed_by = c.principal->inbound ? "peer" : "this_server";
        h.address = c.principal->address;
        h.rtt_ms = c.rtt_ms;
        h.peer_protocol = c.peer_protocol;
        h.peer_version = c.peer_version;
        h.protocol_compatible = c.peer_protocol == kPeerProtocol;
        h.features = c.peer_features;
        h.tls_group = c.tls_group;
        if (!c.missed && c.carriesPrices()) {
            const auto policy = config::Registry::servicePolicy();
            const auto at = SteadyClock::now();
            if (!storage::s3::pricing::pricingPolicyBlocker(policy.pricing)) {
                for (const auto& offer : c.services) {
                    if (offer.until <= at || offer.hops > policy.discovery.accept_max_hops) continue;
                    h.price_offers.push_back({{"publisher_id", offer.publisher}, {"hops", offer.hops},
                                              {"paired", !c.publisherKey(offer, policy, rows_, at).empty()}});
                }
            }
        }
        if (!c.missed && c.introduces() && !c.suggestions.empty()) {
            const auto policy = config::Registry::servicePolicy();
            const auto bot = storage::s3::pricing::managedPriceBotStatus();
            const auto own = storage::s3::pricing::nodePublisherTrust();
            const auto at = SteadyClock::now();
            if (policy.discovery.accept_max_hops >= 2 && policy.pricing.enabled &&
                policy.pricing.source_policy != config::PricingSourcePolicy::Undecided &&
                bot.state == "running" && bot.health_status == "ok" && bot.publish_error.empty() &&
                own.usable() && !own.key_ids.empty()) {
                for (const auto& item : c.suggestions) {
                    if (item.until <= at || item.publisher == own.key_ids.front()) continue;
                    const bool direct = std::ranges::any_of(peers_, [&](const auto& entry) {
                        const auto& link = entry.second.active;
                        return link && link->scraper && link->scraper->publisher == item.publisher && link->scraper->until > at;
                    });
                    if (!direct) h.introductions.push_back(item.address);
                }
            }
        }
    } else {
        h.next_attempt_at = st.next_attempt_wall;
    }
    h.last_error = st.last_error;
    h.last_error_at = st.last_error_at;
    return h;
}

bool LinkService::connected(const uint32_t peerId) const {
    std::scoped_lock lock(mutex_);
    const auto it = peers_.find(peerId);
    return it != peers_.end() && it->second.active && !it->second.active->closed && it->second.active->hello;
}

std::optional<LinkService::Answer> LinkService::request(const uint32_t peerId, const std::string& command,
                                                        json payload, const std::chrono::milliseconds timeout) {
    std::shared_ptr<Connection> conn;
    {
        std::scoped_lock lock(mutex_);
        const auto it = peers_.find(peerId);
        if (it == peers_.end() || !it->second.active || it->second.active->closed || !it->second.active->hello)
            return std::nullopt;
        conn = it->second.active;
    }
    if (conn->principal->api_only && !apiCommand(command)) return std::nullopt;
    const auto answer = callAndWait(*conn->rpc, *conn->session, command, std::move(payload), timeout, &transfers_);
    if (!answer) return std::nullopt;
    Answer out;
    out.ok = answeredOk(answer);
    out.data = dataOf(*answer);
    if (!out.ok) {
        out.code = errorCode(*answer);
        out.error = errorText(*answer);
    }
    return out;
}

void LinkService::offerProxy(const uint32_t peerId) {
    std::shared_ptr<Connection> conn;
    {
        std::scoped_lock lock(mutex_);
        const auto it = peers_.find(peerId);
        if (it == peers_.end() || !it->second.active || it->second.active->closed || !it->second.active->hello) return;
        conn = it->second.active;
        if (std::ranges::find(conn->peer_features, kFeatureProxyMirror) == conn->peer_features.end()) return;
    }
    try {
        const auto row = db::query::peer::Peers::byId(peerId);
        if (!row || row->revoked() || row->api_only) return;
        // Its addresses are nobody's business until it hands something out for that server.
        const auto addresses = row->proxy.serving() ? config::Registry::get().sharing.public_urls : std::vector<std::string>{};
        (void)conn->rpc->call(*conn->session, std::string(proxy_lane::kOffer),
                              {{"serves", row->proxy.serve}, {"allows", row->proxy.allow}, {"addresses", addresses},
                               {"stopped", proxy_links::stoppedOf(row->node_id)}},
                              kRequestTimeout, [](std::optional<json>) {});
    } catch (const std::exception& e) {
        log::Registry::runtime()->warn("[PeerLinks] Could not tell linked server {} about the Proxy Mirror: {}", peerId, e.what());
    }
}

void LinkService::offerProxyToAll() {
    std::vector<uint32_t> connected;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [id, state] : peers_)
            if (state.active && !state.active->closed) connected.push_back(id);
    }
    for (const auto id : connected) offerProxy(id);
}

bool LinkService::notify(const uint32_t peerId, const std::string& command, json payload) {
    std::shared_ptr<Connection> conn;
    {
        std::scoped_lock lock(mutex_);
        const auto it = peers_.find(peerId);
        if (it == peers_.end() || !it->second.active || it->second.active->closed || !it->second.active->hello)
            return false;
        conn = it->second.active;
    }
    if (conn->principal->api_only && !apiCommand(command)) return false;
    (void)conn->rpc->call(*conn->session, command, std::move(payload), kRequestTimeout, [](std::optional<json>) {});
    return true;
}

std::size_t LinkService::disconnect(const uint32_t peerId, const bool notifyUnlinked,
                                    const protocols::ws::Session* spare) {
    std::vector<std::shared_ptr<Connection>> mine;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& c : connections_)
            if (!c->closed && c->principal && !c->principal->pairing && c->principal->peer_id == peerId) mine.push_back(c);
        if (const auto it = peers_.find(peerId); it != peers_.end()) it->second.active.reset();
        rows_.erase(std::remove_if(rows_.begin(), rows_.end(), [&](const Record& r) { return r.id == peerId; }),
                    rows_.end());
    }
    // The sealed lane's connections of this peer go too (link.md invariant 7).
    (void)protocols::device::peer_object::closeConnections(peerId);
    protocols::proxy::front::cancel(peerId);
    protocols::proxy::home::cancel(peerId);
    for (const auto& c : mine) {
        if (c->session.get() == spare) {
            c->session->closeAfterReply();
            continue;
        }
        if (notifyUnlinked && c->hello) {
            // A notice, not a request this end waits for: the close goes out right behind it.
            c->session->send(json{{"command", "peer.unlinked"}, {"payload", json::object()}, {"requestId", "unlinked"}});
            c->session->closeAfterReply();
        } else {
            c->session->close();
        }
    }
    return mine.size();
}

std::optional<json> LinkService::requestFrame(const uint32_t peerId, const std::string& command, json payload,
                                         const std::chrono::milliseconds timeout) {
    std::shared_ptr<Connection> conn;
    {
        std::scoped_lock lock(mutex_);
        if (const auto it = peers_.find(peerId); it != peers_.end() && it->second.active && !it->second.active->closed &&
                                                 it->second.active->hello)
            conn = it->second.active;
    }
    if (!conn || (conn->principal->api_only && !apiCommand(command))) return std::nullopt;
    return callAndWait(*conn->rpc, *conn->session, command, std::move(payload), timeout);
}

std::size_t LinkService::disconnectAll() {
    std::vector<std::shared_ptr<Connection>> all;
    {
        std::scoped_lock lock(mutex_);
        all = connections_;
        for (auto& [_, st] : peers_) st.active.reset();
    }
    for (const auto& c : all) c->session->close();
    (void)protocols::device::peer_object::closeAllConnections();
    protocols::proxy::front::cancelAll();
    protocols::proxy::home::cancelAll();
    return all.size();
}

std::vector<uint32_t> LinkService::announceRotation(const vh::device::ServerIdentity& current,
                                                    const dc::Hash& nextSpki, const uint64_t counter) {
    std::vector<std::shared_ptr<Connection>> targets;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [_, st] : peers_)
            if (st.active && !st.active->closed && st.active->hello) targets.push_back(st.active);
    }
    const auto own = protocols::device::endpoints::nodeId();
    std::vector<std::pair<uint32_t, std::future<std::optional<json>>>> waits;
    for (const auto& c : targets) {
        const auto message = crypto::rotationMessage(nextSpki, c->principal->spki, own, counter);
        const auto signature = crypto::signP256(current.key(), message);
        auto promise = std::make_shared<std::promise<std::optional<json>>>();
        waits.emplace_back(c->principal->peer_id, promise->get_future());
        c->rpc->call(*c->session, "peer.identity.rotate",
                     json{{"next_spki_sha256", dc::toHex(nextSpki)}, {"counter", counter},
                          {"signature", dc::toBase64(signature)}},
                     kRequestTimeout, [promise](std::optional<json> a) { promise->set_value(std::move(a)); });
    }
    std::vector<uint32_t> stored;
    for (auto& [peerId, f] : waits) {
        if (f.wait_for(kRequestTimeout + std::chrono::seconds(1)) != std::future_status::ready) continue;
        if (answeredOk(f.get())) stored.push_back(peerId);
    }
    return stored;
}

// ---- pairing, the dialling side -------------------------------------------------------------------------------------

std::string LinkService::startLink(const uint32_t ownerId, std::vector<Endpoint> endpoints,
                                   std::optional<std::string> expectSpki, std::string comparedBy,
                                   std::string trust, uint32_t upgradeId, ProxySwitches proxy) {
    ensureIo();
    LinkAttempt a;
    a.id = dc::randomHex(8);
    a.owner_id = ownerId;
    a.expect_spki = std::move(expectSpki);
    a.trust = std::move(trust);
    a.upgrade_id = upgradeId;
    a.proxy = proxy;
    const bool automatic = comparedBy == "price_policy";
    if (automatic && (ownerId || !a.expect_spki || a.trust != "api" || upgradeId || endpoints.size() != 1 ||
                      !allowsPricePair(*a.expect_spki, toString(endpoints.front()))))
        throw ops::Denied("no automatic price pairing permission");
    a.compared_by = automatic ? "price_policy" : comparedBy == "desktop" ? "desktop" : "person";
    a.created_at = a.updated_at = wallNow();
    {
        std::scoped_lock lock(attemptsMutex_);
        if (stopping_) throw std::runtime_error("the link service is stopping");
        // Finished attempts are kept a while for peer.link.status, then dropped.
        std::erase_if(attempts_, [this, now = wallNow()](const auto& kv) {
            if (!kv.second.finished() || now - kv.second.updated_at <= 15 * 60) return false;
            cancelled_.erase(kv.first);
            return true;
        });
        attempts_[a.id] = a;
        std::erase_if(attemptThreads_, [](const auto& task) {
            return task.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
        });
        attemptThreads_.push_back(std::async(std::launch::async, [this, id = a.id, endpoints = std::move(endpoints)]() mutable {
            try {
                runAttempt(id, std::move(endpoints));
            } catch (const std::exception& e) {
                updateAttempt(id, [&](LinkAttempt& x) {
                    x.state = "failed";
                    x.error = e.what();
                });
            }
        }));
    }
    return a.id;
}

std::optional<LinkAttempt> LinkService::attempt(const std::string& id) const {
    std::scoped_lock lock(attemptsMutex_);
    const auto it = attempts_.find(id);
    if (it == attempts_.end()) return std::nullopt;
    return it->second;
}

bool LinkService::cancelLink(const std::string& id) {
    {
        std::scoped_lock lock(attemptsMutex_);
        const auto it = attempts_.find(id);
        if (it == attempts_.end() || it->second.finished()) return false;
        cancelled_[id] = true;
    }
    attemptsCv_.notify_all();
    return true;
}

void LinkService::updateAttempt(const std::string& id, const std::function<void(LinkAttempt&)>& change) {
    std::scoped_lock lock(attemptsMutex_);
    if (const auto it = attempts_.find(id); it != attempts_.end()) {
        change(it->second);
        it->second.updated_at = wallNow();
    }
}

bool LinkService::attemptCancelled(const std::string& id) const {
    std::scoped_lock lock(attemptsMutex_);
    if (stopping_) return true;
    const auto it = cancelled_.find(id);
    return it != cancelled_.end() && it->second;
}

void LinkService::runAttempt(const std::string& id, std::vector<Endpoint> endpoints) {
    const auto fail = [&](const std::string& state, const std::string& why) {
        updateAttempt(id, [&](LinkAttempt& x) {
            x.state = state;
            x.error = why;
        });
    };
    const auto snapshot = attempt(id);
    if (!snapshot) return;
    const auto expect = snapshot->expect_spki;
    const auto comparedBy = snapshot->compared_by;
    const auto ownerId = snapshot->owner_id;
    const bool automatic = comparedBy == "price_policy";
    const auto actor = automatic ? std::optional<uint32_t>{} : std::optional<uint32_t>{ownerId};
    const auto identity = vh::device::currentServerIdentity();
    if (!identity) return fail("failed", "the device listener has no server identity yet");
    const auto tls = clientTls();

    // 1. Dial. With expect_spki only that key completes the handshake; without it, any P-256 key but this server's
    //    own (trust on first use: the code closes the gap).
    std::shared_ptr<protocols::ws::TlsTransport> transport;
    std::optional<dc::PublicKey> serverKey;
    std::string address, lastError = "no endpoint given";
    for (const auto& endpoint : endpoints) {
        if (attemptCancelled(id)) return fail("cancelled", "");
        auto seen = std::make_shared<std::optional<dc::PublicKey>>();
        auto refusal = std::make_shared<std::string>();
        auto promise = std::make_shared<std::promise<protocols::ws::client::DialResult>>();
        auto future = promise->get_future();
        dials_.fetch_add(1, std::memory_order_relaxed);
        protocols::ws::client::dial(
            *ioc_,
            {.host = endpoint.host, .port = endpoint.port,
             .target = snapshot->upgrade_id ? "/ws/peer-upgrade" : "/ws", .tls = tls,
             .acceptCertificate = [seen, refusal, expect, own = identity->spkiHex()](X509* leaf) {
                 const auto key = dc::p256KeyOf(leaf);
                 if (!key) {
                     *refusal = "the server's key is not ECDSA P-256";
                     return false;
                 }
                 const auto hex = dc::toHex(key->spkiSha256);
                 if (expect && hex != *expect) {
                     *refusal = "the server's key is " + hex.substr(0, 16) + "..., not the expected " +
                                expect->substr(0, 16) + "...";
                     return false;
                 }
                 if (hex == own) {
                     *refusal = "that address is this server";
                     return false;
                 }
                 *seen = key;
                 return true;
             },
             .timeout = std::chrono::seconds(10), .userAgent = "vaulthalla-server"},
            [promise](protocols::ws::client::DialResult r) { promise->set_value(std::move(r)); });
        auto result = future.get();
        if (result.transport && *seen) {
            transport = std::move(result.transport);
            serverKey = *seen;
            address = toString(endpoint);
            const auto used = std::ranges::find_if(endpoints, [&](const Endpoint& e) {
                return e.host == endpoint.host && e.port == endpoint.port;
            });
            std::rotate(endpoints.begin(), used, std::next(used));  // the one that answered goes first
            break;
        }
        lastError = toString(endpoint) + ": " + (refusal->empty() ? result.error : *refusal);
    }
    if (!transport) return fail("failed", lastError);
    updateAttempt(id, [&](LinkAttempt& x) {
        x.address = address;
        x.peer_spki_sha256 = dc::toHex(serverKey->spkiSha256);
    });

    // 2. A pairing connection: answers to this side's requests, nothing else.
    auto principal = std::make_shared<Principal>();
    principal->spki = serverKey->spkiSha256;
    principal->spki_hex = dc::toHex(serverKey->spkiSha256);
    principal->spki_der = serverKey->spkiDer;
    principal->address = address;
    principal->pairing = true;
    auto rpc = std::make_shared<Rpc>();
    std::shared_ptr<protocols::ws::Router> router;
    {
        std::scoped_lock lock(mutex_);
        router = router_;
    }
    auto session = std::make_shared<protocols::ws::Session>(router);
    protocols::ws::PeerHooks hooks;
    hooks.onResponse = [rpc](const json& frame) { return rpc->onResponse(frame); };
    hooks.onClose = [rpc] { rpc->failAll(); };
    session->attachPeer(std::move(transport), principal, std::move(hooks));
    struct Closer {
        std::shared_ptr<protocols::ws::Session> s;
        ~Closer() { s->close(); }
    } closer{session};

    // 3. The request (card + commitment), B's card and nonce, then the reveal.
    const auto own = keys::localCard();
    const auto nonceA = dc::randomNonce();
    json proposal{{"card", toJson(own)}, {"commitment", dc::toHex(crypto::commitment(identity->spkiSha256(), nonceA))}};
    if (snapshot->trust != "full") proposal["trust"] = snapshot->trust;
    if (automatic) {
        if (!allowsPricePair(principal->spki_hex, address)) return fail("failed", "price introduction withdrawn");
        proposal["automatic"] = true;
    }
    const auto request = callAndWait(*rpc, *session, "peer.pair.request", std::move(proposal), kRequestTimeout);
    if (!answeredOk(request))
        return fail("failed", request ? errorText(*request) : "the other server did not answer peer.pair.request");
    const auto receipt = dataOf(*request);
    if (receipt.value("automatic", false) != automatic)
        return fail("failed", "the other server did not confirm the pairing policy");
    // No nonce reveal to an older server that ignored an API-only request.
    if (receipt.contains("trust") ? receipt.at("trust") != snapshot->trust : snapshot->trust != "full")
        return fail("failed", "the other server did not confirm the selected trust level");
    Card theirs;
    try {
        theirs = cardFromJson(receipt.value("card", json::object()));
    } catch (const ops::Error& e) {
        return fail("failed", std::string("the other server's card is malformed: ") + e.what());
    }
    const auto nonceB = dc::hashFromHex(receipt.value("nonce_b", ""));
    const auto requestId = receipt.value("request_id", "");
    if (!nonceB || requestId.empty()) return fail("failed", "the other server's answer is malformed");
    if (theirs.node_id == own.node_id) return fail("failed", "that server is this one (the same node id)");
    const auto existing = db::query::peer::Peers::liveByNodeId(theirs.node_id);
    if (snapshot->upgrade_id) {
        if (!existing || !existing->api_only || existing->id != snapshot->upgrade_id ||
            existing->spki_sha256 != principal->spki_hex)
            return fail("failed", "the API link changed during pairing");
    } else if (existing)
        return fail("failed", "that server is already linked here (unlink it first)");
    updateAttempt(id, [&](LinkAttempt& x) { x.peer_card = theirs; });

    if (automatic && !allowsPricePair(principal->spki_hex, address)) return fail("failed", "price introduction withdrawn");
    const auto confirmed = callAndWait(*rpc, *session, "peer.pair.confirm",
                                       {{"request_id", requestId}, {"nonce_a", dc::toHex(nonceA)}}, kRequestTimeout);
    if (!answeredOk(confirmed)) return fail("failed", confirmed ? errorText(*confirmed) : "no answer to peer.pair.confirm");

    // 4. The code this side shows; the other server's owner picks it among three.
    const auto code = crypto::sasCode(crypto::sasDigest(serverKey->spkiSha256, identity->spkiSha256(), nonceA, *nonceB,
                                                        crypto::cardHash(own), crypto::cardHash(theirs)));
    updateAttempt(id, [&](LinkAttempt& x) {
        x.state = "awaiting_approval";
        x.code = code;
    });
    audit::record({.action = "peer.link.request", .actor_id = actor,
                   .details = {{"node_id", theirs.node_id}, {"key", principal->spki_hex.substr(0, 16)},
                               {"address", address}, {"pinned", expect.has_value()}}},
                  fmt::format("[peer] asked server {} ('{}', key {}) at {} to link{}", theirs.node_id, theirs.name,
                              principal->spki_hex.substr(0, 16), address, expect ? " (key given)" : ""));

    // 5. Wait for the decision.
    const auto deadline = SteadyClock::now() + (automatic ? std::chrono::seconds(30) : kAttemptLifetime);
    for (;;) {
        {
            std::unique_lock lock(attemptsMutex_);
            attemptsCv_.wait_for(lock, kStatusPoll, [&] { return stopping_ || cancelled_.contains(id); });
        }
        if (attemptCancelled(id)) return fail("cancelled", "");
        if (SteadyClock::now() > deadline) return fail("expired", "no decision in time");
        if (session->closing()) return fail("failed", "the other server closed the connection");
        const auto status = callAndWait(*rpc, *session, "peer.pair.status", {{"request_id", requestId}}, kRequestTimeout);
        if (!answeredOk(status)) {
            if (status && errorCode(*status) == "not_found") return fail("expired", "the request expired");
            return fail("failed", status ? errorText(*status) : "no answer to peer.pair.status");
        }
        const auto state = dataOf(*status).value("state", "");
        if (state == "pending") continue;
        if (state == "denied") {
            audit::record({.action = "peer.link.denied", .outcome = audit::Outcome::Denied, .actor_id = actor,
                           .details = {{"node_id", theirs.node_id}, {"key", principal->spki_hex.substr(0, 16)},
                                       {"trust", snapshot->trust}, {"side", "dialling"}}},
                          fmt::format("[peer] server {} declined the link", theirs.node_id));
            return fail("denied", "the other server declined the link (or its owner picked another code)");
        }
        if (state == "expired") return fail("expired", "the request expired");
        if (state != "approved") return fail("failed", "unexpected state '" + state + "'");
        break;
    }

    if (automatic && (!allowsPricePair(principal->spki_hex, address) ||
                      db::query::device::Devices::spkiKnown(principal->spki_hex)))
        return fail("failed", "price introduction withdrawn or key is a device");
    // 6. Approved over there: this side's row, pinning the key the handshake saw.
    try {
        const db::query::peer::NewPeer peer{
            .node_id = theirs.node_id, .name = theirs.name, .spki_sha256 = principal->spki_hex,
            .attest_public_keys = theirs.attest_public_keys, .wrap_public_key = theirs.wrap_public_key,
            .endpoints = endpoints, .approved_by = ownerId == 0 ? std::nullopt : std::optional<uint32_t>(ownerId),
            .compared_by = comparedBy, .peer_protocol = theirs.peer_protocol,
            .product_version = theirs.product_version, .api_only = snapshot->trust == "api",
            .proxy = snapshot->proxy};
        const auto row = snapshot->upgrade_id ? db::query::peer::Peers::upgrade(snapshot->upgrade_id, peer)
                                              : db::query::peer::Peers::insert(peer);
        if (snapshot->upgrade_id) (void)disconnect(row.id, false);
        updateAttempt(id, [&](LinkAttempt& x) {
            x.state = "linked";
            x.peer_id = row.id;
        });
        audit::record({.action = "peer.link", .actor_id = actor,
                       .details = {{"peer", row.id}, {"node_id", row.node_id}, {"key", row.shortId()},
                                   {"compared_by", row.compared_by}, {"pinned", expect.has_value()},
                                   {"trust", snapshot->trust}, {"side", "dialling"}}},
                      fmt::format("[peer] linked server {} ('{}', key {}); pairing method {}", row.node_id,
                                  row.name, row.shortId(), row.compared_by));
    } catch (const std::exception& e) {
        return fail("failed", std::string("the other server approved, but this side could not record the link (unlink "
                                          "it there and link again): ") + e.what());
    }
    wake();
}

}
