#include "protocols/device/Listener.hpp"

#include "auth/session/Manager.hpp"
#include "cloud/RelayProtocol.hpp"
#include "device/Crypto.hpp"
#include "device/Peer.hpp"
#include "device/ServerIdentity.hpp"
#include "log/Registry.hpp"
#include "peer/Links.hpp"
#include "protocols/device/Endpoints.hpp"
#include "protocols/device/Mcp.hpp"
#include "protocols/device/PeerObject.hpp"
#include "protocols/device/PeerOpaque.hpp"
#include "protocols/packages/Front.hpp"
#include "protocols/http/Session.hpp"
#include "protocols/ws/ConnectionLimit.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/device/Tls.hpp"
#include "protocols/ws/TlsTransport.hpp"
#include "runtime/Deps.hpp"

#include <boost/asio/read.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include "compat/beast_websocket.hpp"

#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>
#include <optional>
#include <stdexcept>
#include <thread>
#include <string_view>

namespace vh::protocols::device {

namespace beast = boost::beast;
namespace bhttp = beast::http;
namespace ssl = asio::ssl;

namespace {

// Chain errors (self-signed, dates, EKU) are not errors here: TLS 1.3's CertificateVerify proves the client holds
// the key, and the key is what gets authorized after the handshake (spec §2).
int acceptAnyChain(int /*preverifyOk*/, X509_STORE_CTX* /*ctx*/) { return 1; }

void warnRefused(const unsigned int limit) {
    static std::atomic<int64_t> lastWarnSeconds{0};
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    auto last = lastWarnSeconds.load(std::memory_order_relaxed);
    if (last != 0 && now - last < 60) return;
    if (!lastWarnSeconds.compare_exchange_strong(last, now, std::memory_order_relaxed)) return;
    log::Registry::ws()->warn(
        "[DeviceServer] Connection limit (device_server.max_connections = {}) reached: {} refused so far", limit,
        ws::ConnectionSlot::refused(ws::ConnectionSlot::Pool::Device));
}

bool isPath(const std::string_view target, const std::string_view path) {
    return target == path || (target.starts_with(path) && target.size() > path.size() && target[path.size()] == '?');
}

// The HTTP routes served on the listener: the lanes nginx forwards on the web side, the transfer calibration lanes
// (this listener only), and MCP.
bool isHttpLane(const std::string_view target) {
    for (const std::string_view prefix : {"/preview", "/download", "/upload", "/transfer"})
        if (target.starts_with(prefix) && (target.size() == prefix.size() || target[prefix.size()] == '/' ||
                                           target[prefix.size()] == '?'))
            return true;
    return isPath(target, "/mcp");
}

// One accepted TCP connection until it is a ws::Session (or refused): TLS handshake, authorization by the client
// key, the HTTP request, path dispatch. Everything runs on the socket's strand.
class Connection : public std::enable_shared_from_this<Connection> {
public:
    Connection(tcp::socket&& socket, ssl::context& tls, std::shared_ptr<ws::Router> router,
               std::unique_ptr<ws::ConnectionSlot> slot)
        : transport_(std::make_shared<ws::TlsTransport>(std::move(socket), tls)),
          timer_(transport_->ws.get_executor()),
          router_(std::move(router)),
          slot_(std::move(slot)) {}

    // A relayed stream (startRelayedConnection only): no client certificate; the key is proven inside the stream.
    Connection(tcp::socket&& socket, std::shared_ptr<ssl::context> tls, std::shared_ptr<ws::Router> router,
               std::unique_ptr<ws::ConnectionSlot> slot, RelayedOrigin origin)
        : Connection(std::move(socket), *tls, std::move(router), std::move(slot)) {
        relayedTls_ = std::move(tls);
        relayed_ = std::move(origin);
    }

    void start() {
        armTimer();
        transport_->ws.next_layer().async_handshake(
            ssl::stream_base::server,
            [self = shared_from_this()](const beast::error_code& ec) { self->onHandshake(ec); });
    }

private:
    tcp::socket& socket() { return beast::get_lowest_layer(transport_->ws); }

    void armTimer() {
        timer_.expires_after(Listener::kHandshakeTimeout);
        timer_.async_wait([weak = weak_from_this()](const beast::error_code& ec) {
            if (ec) return;  // cancelled
            if (const auto self = weak.lock()) self->abort("timed out");
        });
    }

    void abort(const std::string_view why) {
        log::Registry::ws()->debug("[DeviceServer] Dropping a connection from {}: {}", address_, why);
        // A relayed stream refused before its proof passed: the relay service closes it `refused` and audits it.
        if (relayed_ && !proven_ && relayed_->refused) std::exchange(relayed_->refused, nullptr)(why);
        beast::error_code ignored;
        socket().shutdown(tcp::socket::shutdown_both, ignored);
        socket().close(ignored);
    }

    void onHandshake(const beast::error_code& ec) {
        if (ec) return abort("TLS handshake failed: " + ec.message());
        group_ = tls::negotiatedGroup(transport_->ws.next_layer().native_handle());
        if (relayed_) return sendChallenge();
        try {
            // A dual-stack socket reports IPv4 clients as ::ffff:a.b.c.d; everything downstream (last_ip, pairing
            // rate limits, the loopback test) sees the IPv4 address.
            auto remote = socket().remote_endpoint().address();
            if (remote.is_v6() && remote.to_v6().is_v4_mapped())
                remote = asio::ip::make_address_v4(asio::ip::v4_mapped, remote.to_v6());
            address_ = remote.to_string();
        } catch (...) {
            return abort("peer vanished");
        }

        const auto key = vh::device::crypto::p256KeyOf(SSL_get0_peer_certificate(transport_->ws.next_layer().native_handle()));
        if (!key) return abort("client certificate is not ECDSA P-256");

        try {
            authorization_ = vh::device::authorize(*key, address_);
        } catch (const std::exception& e) {
            log::Registry::ws()->error("[DeviceServer] Refusing a connection from {}: authorization failed: {}", address_,
                                       e.what());
            return abort("authorization failed");
        }
        if (authorization_.user) endpoints::noteDeviceHandshake(address_);
        noteGroup();
        readRequest();
    }

    // ---- a relayed stream: the browser's key proof (cloud/RelayProtocol.hpp), before anything else -----------------

    void sendChallenge() {
        address_ = relayed_->address;
        SSL* ssl = transport_->ws.next_layer().native_handle();
        // Channel binding: the proof signs this TLS session's exporter, so it can't be carried into another session.
        if (SSL_export_keying_material(ssl, exporter_.data(), exporter_.size(), cloud::relay::kExporterLabel.data(),
                                       cloud::relay::kExporterLabel.size(), nullptr, 0, 0) != 1)
            return abort("no TLS exporter");
        fillNonce(nonce_);
        challenge_ = cloud::relay::challengeRecord(nonce_);
        asio::async_write(transport_->ws.next_layer(), asio::buffer(challenge_),
                          [self = shared_from_this()](const beast::error_code& e, std::size_t) {
                              if (e) return self->abort("challenge not sent: " + e.message());
                              self->readProof();
                          });
    }

    void readProof() {
        asio::async_read(transport_->ws.next_layer(), asio::buffer(proof_),
                         [self = shared_from_this()](const beast::error_code& e, std::size_t) {
                             if (e) return self->abort("no key proof: " + e.message());
                             self->onProof();
                         });
    }

    void onProof() {
        const auto check = cloud::relay::verifyProof(proof_, relayed_->spki_sha256, relayed_->jti, nonce_, exporter_);
        if (!check.ok()) return abort(cloud::relay::toString(check.refusal));
        try {
            authorization_ = vh::device::authorize(*check.key, address_, true);
        } catch (const std::exception& e) {
            log::Registry::ws()->error("[DeviceServer] Refusing a relayed stream: authorization failed: {}", e.what());
            return abort("authorization failed");
        }
        proven_ = true;
        relayed_->refused = nullptr;
        if (relayed_->proven) std::exchange(relayed_->proven, nullptr)();
        log::Registry::ws()->debug("[DeviceServer] Relayed stream proved browser key {} ({})", authorization_.peer->shortId(),
                                   authorization_.user ? "paired" : "pairing only");
        noteGroup();
        readRequest();
    }

    // The key exchange this connection negotiated: logged, and kept per paired device for device.list.
    void noteGroup() {
        const auto& peer = authorization_.peer;
        log::Registry::ws()->debug("[DeviceServer] Connection from {}{}: key exchange {}", address_,
                                   peer ? " (" + peer->shortId() + ")" : std::string(), group_.value_or("unknown"));
        if (group_ && peer && peer->deviceRowId && authorization_.user) tls::noteDeviceGroup(*peer->deviceRowId, *group_);
    }

    static void fillNonce(std::array<uint8_t, cloud::relay::kNonceBytes>& out) {
        const auto n = vh::device::crypto::randomNonce();
        std::ranges::copy(n, out.begin());
    }

    void readRequest() {
        // The header only: an upload's body is the HTTP session's to stream.
        parser_ = std::make_unique<protocols::http::HeaderParser>();
        parser_->body_limit(std::numeric_limits<uint64_t>::max());
        bhttp::async_read_header(transport_->ws.next_layer(), buffer_, *parser_,
                                [self = shared_from_this()](const beast::error_code& ec2, std::size_t) {
                                    self->onRequest(ec2);
                                });
    }

    void onRequest(const beast::error_code& ec) {
        if (ec) return abort("no HTTP request: " + ec.message());
        timer_.cancel();
        dispatch();
    }

    // The one place a path picks its handler: /ws (the console's Router), the HTTP lanes and /mcp (an HTTP session
    // on its own thread, as the device's user), the sealed lane (a linked server's, as no user). A pairing-only
    // connection gets only /ws.
    void dispatch() {
        const auto& header = parser_->get();
        const std::string target{header.target()};
        const bool upgrade = target == "/ws/peer-upgrade";
        if (upgrade && (!authorization_.linked || !authorization_.linked->api_only))
            return respond(bhttp::status::forbidden, "an API link is required");
        if (isPath(target, "/ws") || upgrade) {
            request_ = std::make_shared<RequestType>(header.method(), header.target(), header.version());
            for (const auto& f : header) request_->insert(f.name_string(), f.value());
            if (!beast::websocket::is_upgrade(*request_)) return respond(bhttp::status::upgrade_required, "websocket only");
            // design/peers/link.md: a linked server's key is a Peer session, run by the link service.
            if (upgrade) authorization_.peer->upgradePeerId = authorization_.linked->peer_id;
            if (authorization_.linked && !upgrade) {
                const auto links = peer::linkService();
                if (!links) return respond(bhttp::status::service_unavailable, "not available");
                links->acceptInbound(transport_, *request_, authorization_.linked, std::move(slot_));
                return;
            }
            const auto session = std::make_shared<ws::Session>(router_);
            session->holdConnectionSlot(std::move(slot_));
            session->acceptDevice(transport_, *request_, authorization_.peer, authorization_.user);
            return;
        }
        // design/peers/mirror.md "Contents": the sealed lane (and the encrypted mirror's object lane, PeerOpaque.hpp)
        // is a linked server's alone; to any other key it does not exist. Its connection is an HTTP session as no
        // user, which serves those lanes and nothing else.
        const bool sealedLane = peer_object::isTarget(target) || peer_opaque::isTarget(target) ||
                                protocols::packages::front::isTarget(target);
        if (sealedLane && (!authorization_.linked || authorization_.linked->api_only)) return respond(bhttp::status::not_found, "not found");
        if (sealedLane || isHttpLane(target)) {
            if (!sealedLane && !authorization_.user) return respond(bhttp::status::forbidden, "device_unknown");
            auto session = protocols::http::Session::openDevice(
                protocols::http::DeviceConnection{.transport = transport_, .peer = authorization_.peer,
                                                  .user = sealedLane ? nullptr : authorization_.user,
                                                  .slot = std::move(slot_),
                                                  .mcp = sealedLane ? nullptr : &protocols::device::mcp::handle,
                                                  .linked = sealedLane ? authorization_.linked : nullptr},
                std::move(parser_), std::move(buffer_));
            try {
                std::thread([session = std::move(session)] {
                    try {
                        session->run();
                    } catch (const std::exception& e) {
                        log::Registry::http()->error("[DeviceServer] HTTP session ended: {}", e.what());
                    }
                }).detach();
            } catch (const std::exception& e) {
                log::Registry::http()->error("[DeviceServer] Could not start a connection thread: {}", e.what());
            }
            return;
        }
        respond(bhttp::status::not_found, "not found");
    }

    void respond(const bhttp::status status, const std::string_view body) {
        auto res = std::make_shared<bhttp::response<bhttp::string_body>>(status, parser_->get().version());
        res->set(bhttp::field::server, "Vaulthalla");
        res->set(bhttp::field::content_type, "text/plain");
        res->keep_alive(false);
        res->body() = std::string(body);
        res->prepare_payload();
        armTimer();
        bhttp::async_write(transport_->ws.next_layer(), *res,
                          [self = shared_from_this(), res](const beast::error_code&, std::size_t) {
                              self->transport_->ws.next_layer().async_shutdown(
                                  [self](const beast::error_code&) { self->abort("response sent"); });
                          });
    }

    std::shared_ptr<ws::TlsTransport> transport_;
    asio::steady_timer timer_;
    std::shared_ptr<ws::Router> router_;
    std::unique_ptr<ws::ConnectionSlot> slot_;
    beast::flat_buffer buffer_{16384};
    std::unique_ptr<protocols::http::HeaderParser> parser_;
    std::shared_ptr<RequestType> request_;
    std::string address_{"unknown"};
    vh::device::Authorization authorization_;
    // Relayed streams only.
    std::shared_ptr<ssl::context> relayedTls_;
    std::optional<RelayedOrigin> relayed_;
    bool proven_ = false;
    std::optional<std::string> group_;
    std::array<uint8_t, cloud::relay::kNonceBytes> nonce_{};
    std::array<uint8_t, cloud::relay::kExporterBytes> exporter_{};
    std::array<uint8_t, cloud::relay::kChallengeRecordBytes> challenge_{};
    std::array<uint8_t, cloud::relay::kProofRecordBytes> proof_{};
};

}

std::shared_ptr<ssl::context> makeServerContext(const vh::device::ServerIdentity& identity) {
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
    SSL_CTX* native = ctx->native_handle();
    if (SSL_CTX_set_min_proto_version(native, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(native, TLS1_3_VERSION) != 1)
        throw std::runtime_error("device listener: cannot restrict TLS to 1.3");
    SSL_CTX_set_options(native, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_num_tickets(native, 0);
    SSL_CTX_set_session_cache_mode(native, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_use_certificate(native, identity.certificate()) != 1 ||
        SSL_CTX_use_PrivateKey(native, identity.key()) != 1 || SSL_CTX_check_private_key(native) != 1)
        throw std::runtime_error("device listener: cannot load the server identity");
    // Devices sign with Secure Enclave P-256 keys, which sign nothing else (spec §2).
    if (SSL_CTX_set1_client_sigalgs_list(native, "ECDSA+SHA256") != 1)
        throw std::runtime_error("device listener: cannot set the client signature algorithms");
    SSL_CTX_set_verify(native, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, acceptAnyChain);
    if (!tls::restrictGroups(native)) throw std::runtime_error("device listener: cannot set the key exchange groups");
    return ctx;
}

std::shared_ptr<ssl::context> makeClientContext(const vh::device::ServerIdentity& identity) {
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
    SSL_CTX* native = ctx->native_handle();
    if (SSL_CTX_set_min_proto_version(native, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(native, TLS1_3_VERSION) != 1)
        throw std::runtime_error("server link: cannot restrict TLS to 1.3");
    SSL_CTX_set_options(native, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(native, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_use_certificate(native, identity.certificate()) != 1 ||
        SSL_CTX_use_PrivateKey(native, identity.key()) != 1 || SSL_CTX_check_private_key(native) != 1)
        throw std::runtime_error("server link: cannot load the server identity");
    // The other server's listener signs with its P-256 identity key, and asks for this one's.
    if (SSL_CTX_set1_sigalgs_list(native, "ECDSA+SHA256") != 1 ||
        SSL_CTX_set1_client_sigalgs_list(native, "ECDSA+SHA256") != 1)
        throw std::runtime_error("server link: cannot set the signature algorithms");
    // No trust store: each connection's verify callback compares the key with its pin.
    SSL_CTX_set_verify(native, SSL_VERIFY_PEER, nullptr);
    if (!tls::restrictGroups(native)) throw std::runtime_error("server link: cannot set the key exchange groups");
    return ctx;
}

std::shared_ptr<ssl::context> makeRelayedServerContext(const vh::device::ServerIdentity& identity) {
    auto ctx = std::make_shared<ssl::context>(ssl::context::tls_server);
    SSL_CTX* native = ctx->native_handle();
    if (SSL_CTX_set_min_proto_version(native, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(native, TLS1_3_VERSION) != 1)
        throw std::runtime_error("relayed streams: cannot restrict TLS to 1.3");
    SSL_CTX_set_options(native, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_num_tickets(native, 0);
    SSL_CTX_set_session_cache_mode(native, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_use_certificate(native, identity.certificate()) != 1 ||
        SSL_CTX_use_PrivateKey(native, identity.key()) != 1 || SSL_CTX_check_private_key(native) != 1)
        throw std::runtime_error("relayed streams: cannot load the server identity");
    // No certificate request: the browser proves its key inside the stream (cloud/RelayProtocol.hpp).
    SSL_CTX_set_verify(native, SSL_VERIFY_NONE, nullptr);
    if (!tls::restrictGroups(native)) throw std::runtime_error("relayed streams: cannot set the key exchange groups");
    return ctx;
}

void startRelayedConnection(tcp::socket&& socket, std::shared_ptr<ssl::context> tls, std::shared_ptr<ws::Router> router,
                            const unsigned int maxConnections, RelayedOrigin origin) {
    if (!tls || !router) throw std::invalid_argument("relayed streams: no TLS context or router");
    auto slot = ws::ConnectionSlot::tryAcquire(maxConnections, ws::ConnectionSlot::Pool::Device);
    if (!slot) {
        warnRefused(std::max(1u, maxConnections));
        if (origin.refused) origin.refused("connection limit");
        beast::error_code ignored;
        socket.close(ignored);
        return;
    }
    std::make_shared<Connection>(std::move(socket), std::move(tls), std::move(router), std::move(slot), std::move(origin))
        ->start();
}

Listener::Listener(asio::io_context& ioc, std::shared_ptr<ssl::context> tls, std::shared_ptr<ws::Router> router,
                   const unsigned int maxConnections)
    : ioc_(ioc), tls_(std::move(tls)), router_(std::move(router)), maxConnections_(maxConnections) {}

void Listener::setTls(std::shared_ptr<ssl::context> tls) {
    if (!tls) throw std::invalid_argument("device listener: no TLS context");
    std::scoped_lock lock(tlsMutex_);
    if (tls_) retiredTls_.push_back(std::move(tls_));
    tls_ = std::move(tls);
}

namespace {

std::shared_ptr<tcp::acceptor> openAcceptor(asio::io_context& ioc, const tcp::endpoint& endpoint) {
    auto acceptor = std::make_shared<tcp::acceptor>(ioc);
    beast::error_code ec;
    acceptor->open(endpoint.protocol(), ec);
    if (!ec) acceptor->set_option(asio::socket_base::reuse_address(true), ec);
    // [::] takes IPv4 too (as ::ffff:a.b.c.d); [::1] only itself.
    if (!ec && endpoint.address().is_v6())
        acceptor->set_option(asio::ip::v6_only(!endpoint.address().is_unspecified()), ec);
    if (!ec) acceptor->bind(endpoint, ec);
    if (!ec) acceptor->listen(asio::socket_base::max_listen_connections, ec);
    if (ec) {
        beast::error_code ignored;
        acceptor->close(ignored);
        const auto host = endpoint.address().is_v6() ? "[" + endpoint.address().to_string() + "]"
                                                     : endpoint.address().to_string();
        throw std::runtime_error("cannot listen on " + host + ":" + std::to_string(endpoint.port()) + ": " +
                                 ec.message());
    }
    return acceptor;
}

}

void Listener::listen(const tcp::endpoint& endpoint) {
    close();
    auto acceptor = openAcceptor(ioc_, endpoint);
    acceptors_.push_back(acceptor);
    closed_.store(false, std::memory_order_release);
    doAccept(acceptor);
}

void Listener::listenAlso(const tcp::endpoint& endpoint) {
    if (closed_.load(std::memory_order_acquire)) return listen(endpoint);
    auto acceptor = openAcceptor(ioc_, endpoint);
    acceptors_.push_back(acceptor);
    doAccept(acceptor);
}

void Listener::close() noexcept {
    closed_.store(true, std::memory_order_release);
    for (const auto& acceptor : acceptors_) {
        beast::error_code ec;
        acceptor->cancel(ec);
        acceptor->close(ec);
    }
    acceptors_.clear();
}

tcp::endpoint Listener::localEndpoint() const {
    const auto all = localEndpoints();
    return all.empty() ? tcp::endpoint{} : all.front();
}

std::vector<tcp::endpoint> Listener::localEndpoints() const {
    std::vector<tcp::endpoint> out;
    for (const auto& acceptor : acceptors_) {
        beast::error_code ec;
        const auto ep = acceptor->local_endpoint(ec);
        if (!ec) out.push_back(ep);
    }
    return out;
}

void Listener::doAccept(const std::shared_ptr<tcp::acceptor>& acceptor) {
    if (closed_.load(std::memory_order_acquire) || !acceptor->is_open()) return;
    acceptor->async_accept(asio::make_strand(ioc_), [self = shared_from_this(), acceptor](const beast::error_code& ec,
                                                                                         tcp::socket socket) mutable {
        if (ec) {
            if (ec == asio::error::operation_aborted || self->closed_.load(std::memory_order_acquire)) return;
            log::Registry::ws()->debug("[DeviceServer] accept error: {}", ec.message());
            return self->doAccept(acceptor);
        }
        const auto limit = self->maxConnections_.load(std::memory_order_relaxed);
        if (auto slot = ws::ConnectionSlot::tryAcquire(limit, ws::ConnectionSlot::Pool::Device)) {
            beast::error_code ignored;
            socket.set_option(tcp::no_delay(true), ignored);
            socket.set_option(asio::socket_base::keep_alive(true), ignored);
            std::shared_ptr<ssl::context> tls;
            {
                std::scoped_lock lock(self->tlsMutex_);
                tls = self->tls_;
            }
            std::make_shared<Connection>(std::move(socket), *tls, self->router_, std::move(slot))->start();
        } else {
            // A TLS client can't read a plaintext 503: over the cap the connection is simply closed.
            warnRefused(std::max(1u, limit));
            beast::error_code ignored;
            socket.close(ignored);
        }
        self->doAccept(acceptor);
    });
}

}
