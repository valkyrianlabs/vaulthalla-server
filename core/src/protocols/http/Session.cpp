#include "protocols/http/Session.hpp"
#include "auth/identity/Gate.hpp"
#include "platform/Durable.hpp"
#include "protocols/device/Scope.hpp"
#include "device/ScopeAudit.hpp"

#include "config/Registry.hpp"
#include "log/Registry.hpp"
#include "protocols/http/Router.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/handler/Common.hpp"
#include "protocols/http/handler/Handlers.hpp"
#include "protocols/http/upload/Content.hpp"
#include "protocols/http/upload/Coordinator.hpp"
#include "protocols/device/PeerObject.hpp"
#include "protocols/device/PeerOpaque.hpp"
#include "protocols/device/Transfer.hpp"
#include "protocols/proxy/Front.hpp"
#include "protocols/http/upload/Resumable.hpp"
#include "protocols/ws/ConnectionLimit.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/TlsTransport.hpp"
#include "device/Peer.hpp"
#include "peer/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "share/Traffic.hpp"
#include "log/AuditOrigin.hpp"
#include "storage/PlaintextReader.hpp"

#include <boost/asio/dispatch.hpp>
#include <nlohmann/json.hpp>
#include <boost/asio/post.hpp>
#include <condition_variable>

#include <algorithm>
#include <array>
#include <boost/system/system_error.hpp>
#include <chrono>
#include <limits>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <poll.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <sys/socket.h>
#include <variant>
#include <vector>

namespace vh::protocols::http {
namespace {
// A target for the log: the query of a download that needs no cookie is its bearer token.
[[nodiscard]] std::string_view redactedTarget(const std::string_view target) {
    for (const std::string_view link : {"/download/link", "/download/package"})
        if (target.starts_with(link)) return link;
    return target;
}

constexpr std::size_t kReadBufferBytes = 64u * 1024u;
// Buffered (non-upload-stream) bodies: batch JSON, upload-session JSON, text saves. Never more than these need.
[[nodiscard]] std::size_t maxBufferedBodyBytes() {
    const auto text = static_cast<std::size_t>(config::Registry::get().preview.text.max_edit_bytes);
    return std::max<std::size_t>(4u * 1024u * 1024u, text + 64u * 1024u);
}

// Every route that takes a body needs a session; refuse cookieless bodies before reading a byte of them.
[[nodiscard]] bool carriesSessionCookie(const boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser) {
    const auto it = parser.get().find(boost::beast::http::field::cookie);
    if (it == parser.get().end()) return false;
    const std::string_view cookies(it->value().data(), it->value().size());
    return cookies.find("refresh=") != std::string_view::npos;  // also matches share_refresh=
}
constexpr std::size_t kStreamChunkBytes = 256u * 1024u;
// Keep-alive wait for the next request, and per-operation inactivity limits once a request is in flight. A slow
// but progressing client (media over a weak uplink) is fine; a stalled one is dropped and frees its thread.
std::atomic<int64_t> idleTimeoutMs{20'000};
std::atomic<int64_t> readTimeoutMs{60'000};
std::atomic<int64_t> writeTimeoutMs{60'000};

[[nodiscard]] SessionLifetimes& sessionLifetimes() {
    static SessionLifetimes value;
    return value;
}

[[nodiscard]] SessionLifetimes& deviceSessionLifetimes() {
    static SessionLifetimes value;
    return value;
}

// The device listener's routes over HTTP: the human lanes nginx forwards on the web side, and /mcp.
// design/cloud/relay.md, wave 2: what a relayed (or relay-paired) device may ask on these lanes: reading only.
[[nodiscard]] bool isReadOnlyDeviceRequest(const boost::beast::http::verb method, const std::string_view target) {
    if (method != boost::beast::http::verb::get && method != boost::beast::http::verb::head) return false;
    for (const std::string_view prefix : {"/preview", "/download"})
        if (target.starts_with(prefix) && (target.size() == prefix.size() || target[prefix.size()] == '/' ||
                                           target[prefix.size()] == '?'))
            return true;
    return false;
}

[[nodiscard]] bool isDeviceLaneTarget(const std::string_view target) {
    for (const std::string_view prefix : {"/preview", "/download", "/upload"})
        if (target.starts_with(prefix) && (target.size() == prefix.size() || target[prefix.size()] == '/' ||
                                           target[prefix.size()] == '?'))
            return true;
    return false;
}

[[nodiscard]] bool isMcpTarget(const std::string_view target) {
    return target == "/mcp" || target.starts_with("/mcp?");
}

// TLS on the device listener: the stream is Asio's async ssl::stream on the device listener's io_context, so each
// blocking call starts one async op on the stream's strand and waits for it against the deadline (cancelling the
// socket's I/O when it passes). The bytes go through buffers owned by the op, never the caller's, so an op that
// outlives an abandoned wait can't touch freed memory.
class TlsStream final : public ByteStream {
public:
    explicit TlsStream(std::shared_ptr<ws::TlsTransport> transport) : transport_(std::move(transport)) {}

protected:
    std::size_t readSome(boost::asio::mutable_buffer buffer, boost::system::error_code& ec) override {
        auto op = std::make_shared<Op>();
        op->data.resize(std::min<std::size_t>(buffer.size(), kOpBufferBytes));
        start(op, [op](ws::TlsTransport& t, auto&& done) {
            t.ws.next_layer().async_read_some(boost::asio::buffer(op->data), std::forward<decltype(done)>(done));
        });
        const auto n = wait(op, ec);
        if (n) std::memcpy(buffer.data(), op->data.data(), n);
        return n;
    }

    std::size_t writeSome(boost::asio::const_buffer buffer, boost::system::error_code& ec) override {
        auto op = std::make_shared<Op>();
        const auto* bytes = static_cast<const uint8_t*>(buffer.data());
        op->data.assign(bytes, bytes + std::min<std::size_t>(buffer.size(), kOpBufferBytes));
        start(op, [op](ws::TlsTransport& t, auto&& done) {
            t.ws.next_layer().async_write_some(boost::asio::buffer(op->data), std::forward<decltype(done)>(done));
        });
        return wait(op, ec);
    }

private:
    static constexpr std::size_t kOpBufferBytes = 256u * 1024u;
    static constexpr auto kCancelGrace = std::chrono::seconds(5);

    struct Op {
        std::mutex mutex;
        std::condition_variable cv;
        bool done = false;
        std::size_t n = 0;
        boost::system::error_code ec{};
        std::vector<uint8_t> data;
    };

    template<class Start>
    void start(const std::shared_ptr<Op>& op, Start&& begin) {
        auto transport = transport_;
        boost::asio::dispatch(transport->ws.get_executor(), [transport, op, begin = std::forward<Start>(begin)] {
            begin(*transport, [op](const boost::system::error_code& e, const std::size_t n) {
                std::scoped_lock lock(op->mutex);
                op->ec = e;
                op->n = n;
                op->done = true;
                op->cv.notify_all();
            });
        });
    }

    std::size_t wait(const std::shared_ptr<Op>& op, boost::system::error_code& ec) {
        std::unique_lock lock(op->mutex);
        if (op->cv.wait_for(lock, timeout_, [&] { return op->done; })) {
            ec = op->ec;
            return op->n;
        }
        lock.unlock();
        auto transport = transport_;
        boost::asio::post(transport->ws.get_executor(), [transport] {
            boost::system::error_code ignored;
            boost::beast::get_lowest_layer(transport->ws).cancel(ignored);
        });
        lock.lock();
        (void)op->cv.wait_for(lock, kCancelGrace, [&] { return op->done; });
        ec = boost::asio::error::timed_out;
        return 0;
    }

    std::shared_ptr<ws::TlsTransport> transport_;
};

[[nodiscard]] std::mutex& activeSessionsMutex() {
    static std::mutex value;
    return value;
}

[[nodiscard]] std::vector<std::weak_ptr<Session>>& activeSessions() {
    static std::vector<std::weak_ptr<Session>> value;
    return value;
}

void pruneActiveSessionsLocked() {
    auto& sessions = activeSessions();
    sessions.erase(
        std::remove_if(sessions.begin(), sessions.end(), [](const std::weak_ptr<Session>& item) {
            return item.expired();
        }),
        sessions.end()
    );
}

void registerActiveSession(const std::shared_ptr<Session>& session) {
    std::scoped_lock lock(activeSessionsMutex());
    pruneActiveSessionsLocked();
    activeSessions().push_back(session);
}

void unregisterActiveSession(const Session* session) {
    std::scoped_lock lock(activeSessionsMutex());
    auto& sessions = activeSessions();
    sessions.erase(
        std::remove_if(sessions.begin(), sessions.end(), [session](const std::weak_ptr<Session>& item) {
            const auto locked = item.lock();
            return !locked || locked.get() == session;
        }),
        sessions.end()
    );
}

[[nodiscard]] status statusForException(const std::exception& e) {
    const std::string message = e.what();
    if (message.contains("token") || message.contains("Unauthorized") || message.contains("requires a ready share session") ||
        message.contains("requires a user session"))
        return status::unauthorized;
    if (message.contains("denied") || message.contains("Permission")) return status::forbidden;
    if (message.contains("not found")) return status::not_found;
    if (message.contains("exceeds") || message.contains("too large")) return status::payload_too_large;
    return status::bad_request;
}
} // namespace

std::size_t TimedStream::readSome(const boost::asio::mutable_buffer buffer, boost::system::error_code& ec) {
    return io(true, [&](boost::system::error_code& e) { return socket_.read_some(buffer, e); }, ec);
}

std::size_t TimedStream::writeSome(const boost::asio::const_buffer buffer, boost::system::error_code& ec) {
    return io(false, [&](boost::system::error_code& e) { return socket_.write_some(buffer, e); }, ec);
}

std::size_t TimedStream::io(const bool reading, const std::function<std::size_t(boost::system::error_code&)>& op,
                           boost::system::error_code& ec) {
    const auto deadline = std::chrono::steady_clock::now() + timeout_;
    for (;;) {
        const auto n = op(ec);
        if (ec != boost::asio::error::would_block && ec != boost::asio::error::try_again) return n;
        ec.clear();

        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) {
            ec = boost::asio::error::timed_out;
            return 0;
        }
        pollfd pfd{.fd = socket_.native_handle(), .events = static_cast<short>(reading ? POLLIN : POLLOUT), .revents = 0};
        const int ready = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(remaining.count(), 60'000)));
        if (ready < 0) {
            if (errno == EINTR) continue;
            ec = boost::system::error_code(errno, boost::system::system_category());
            return 0;
        }
        if (ready == 0 && std::chrono::steady_clock::now() >= deadline) {
            ec = boost::asio::error::timed_out;
            return 0;
        }
        // Readable/writable (or hung up: the next op reports EOF/EPIPE): retry.
    }
}

void Session::setTimeoutsForTesting(const std::chrono::milliseconds idle, const std::chrono::milliseconds io) {
    idleTimeoutMs.store(idle.count());
    readTimeoutMs.store(io.count());
    writeTimeoutMs.store(io.count());
}

struct Session::Device {
    DeviceConnection connection;
    std::shared_ptr<ws::Session> principal;  // null on a pairing-only connection and a linked server's
    std::unique_ptr<HeaderParser> first;     // the request the listener already read the header of
    protocols::device::peer_object::Registration linkedRegistration{};  // a linked server's: unlinking cancels it
    unsigned linkedRequests{0};   // a linked server's: requests this connection has carried
    bool laneCounted{false};      // ...and whether one of them was an object lane request (peer_opaque::counters)
};

Session::Session(tcp::socket socket) : lifetime_(sessionLifetimes()), socket_(std::move(socket)) {
    buffer_.max_size(8192);
    stream_ = std::make_unique<TimedStream>(*socket_);
    nativeHandle_.store(socket_->native_handle(), std::memory_order_release);
    boost::system::error_code ec;
    socket_->non_blocking(true, ec);
    socket_->set_option(tcp::no_delay(true), ec);
}

Session::Session(DeviceConnection connection, std::unique_ptr<HeaderParser> first, beast::flat_buffer buffer)
    : lifetime_(sessionLifetimes()), buffer_(std::move(buffer)) {
    deviceLifetime_.emplace(deviceSessionLifetimes());
    if (!connection.transport || !connection.peer) throw std::invalid_argument("device HTTP session needs its transport");
    buffer_.max_size(std::max<std::size_t>(8192, buffer_.size()));
    stream_ = std::make_unique<TlsStream>(connection.transport);
    nativeHandle_.store(beast::get_lowest_layer(connection.transport->ws).native_handle(), std::memory_order_release);
    device_ = std::make_unique<Device>(Device{.connection = std::move(connection), .principal = nullptr,
                                              .first = std::move(first)});
}

Session::~Session() {
    if (device_ && device_->principal) device_->principal->close();
}

std::shared_ptr<Session> Session::open(tcp::socket socket) {
    auto session = std::make_shared<Session>(std::move(socket));
    registerActiveSession(session);
    return session;
}

std::shared_ptr<Session> Session::openDevice(DeviceConnection connection, std::unique_ptr<HeaderParser> first,
                                             beast::flat_buffer buffer) {
    auto user = connection.user;
    auto peer = connection.peer;
    auto session = std::make_shared<Session>(std::move(connection), std::move(first), std::move(buffer));
    if (const auto linked = session->device_->connection.linked) {
        session->device_->linkedRegistration =
            protocols::device::peer_object::track(linked->peer_id, [weak = std::weak_ptr<Session>(session)] {
                if (const auto s = weak.lock()) s->cancel();
            });
    } else if (user) {
        // Revocation, revokeSessions and the sweeper close the principal; that ends this connection too.
        session->device_->principal = ws::Session::devicePrincipal(
            std::move(peer), std::move(user), [weak = std::weak_ptr<Session>(session)] {
                if (const auto s = weak.lock()) s->cancel();
            });
    }
    registerActiveSession(session);
    return session;
}

bool Session::waitUntilNoDeviceSessionsAlive(const std::chrono::milliseconds timeout) {
    return deviceSessionLifetimes().waitUntilNoneAlive(timeout);
}

bool Session::stopping() const noexcept {
    if (stopRequested_.load(std::memory_order_acquire)) return true;
    return device_ && device_->principal && device_->principal->closing();
}

bool Session::waitUntilNoneAlive(const std::chrono::milliseconds timeout) {
    return sessionLifetimes().waitUntilNoneAlive(timeout);
}

void Session::run() {
    const auto self = shared_from_this();
    while (!stopping() && read_one()) {}
    do_close();
    if (device_ && device_->principal) device_->principal->close();
    unregisterActiveSession(this);
}

void Session::cancel() noexcept {
    stopRequested_.store(true, std::memory_order_release);
    std::scoped_lock lock(socketMutex_);
    const auto fd = nativeHandle_.load(std::memory_order_acquire);
    if (fd >= 0) (void)::shutdown(fd, SHUT_RDWR);
}

void Session::cancelAllActive() noexcept {
    std::vector<std::shared_ptr<Session>> sessions;
    {
        std::scoped_lock lock(activeSessionsMutex());
        pruneActiveSessionsLocked();
        sessions.reserve(activeSessions().size());
        for (const auto& item : activeSessions()) {
            if (auto session = item.lock()) sessions.push_back(std::move(session));
        }
    }

    for (const auto& session : sessions) {
        if (session) session->cancel();
    }
}

request Session::make_request_from_parser(
    const boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser,
    std::string body
) {
    const auto& src = parser.get();
    request req{src.method(), src.target(), src.version()};
    for (const auto& field : src)
        req.insert(field.name_string(), field.value());
    req.keep_alive(src.keep_alive());
    req.body() = std::move(body);
    return req;
}

bool Session::read_one() {
    if (stopping()) return false;

    if (device_ && device_->first) {
        const auto first = std::move(device_->first);  // the listener read this header already
        stream_->setTimeout(std::chrono::milliseconds(readTimeoutMs.load()));
        return serve(*first);
    }

    HeaderParser parser;
    parser.body_limit(std::numeric_limits<uint64_t>::max());

    auto idle = std::chrono::milliseconds(idleTimeoutMs.load());
    if (device_ && device_->connection.linked) {
        // A linked server's kept connection (protocols/device/PeerOpaque.hpp): bounded in requests and idle time.
        if (device_->linkedRequests >= protocols::device::peer_opaque::kMaxRequestsPerConnection) return false;
        idle = std::min<std::chrono::milliseconds>(idle, protocols::device::peer_opaque::kIdleTimeout);
    }
    beast::error_code ec;
    stream_->setTimeout(idle);
    boost::beast::http::read_header(*stream_, buffer_, parser, ec);
    if (ec == boost::beast::http::error::end_of_stream || ec == boost::asio::error::eof ||
        ec == boost::asio::error::timed_out) return false;
    stream_->setTimeout(std::chrono::milliseconds(readTimeoutMs.load()));
    if (ec) {
        if (!stopping() && ec != boost::asio::ssl::error::stream_truncated)
            log::Registry::http()->error("[Session] Header read error: {}", ec.message());
        return false;
    }
    return serve(parser);
}

model::preview::Response Session::route(request&& req) {
    if (device_ && isMcpTarget(std::string_view(req.target().data(), req.target().size()))) {
        if (!device_->connection.mcp) return Router::makeErrorResponse(req, "Not found", status::not_found);
        return device_->connection.mcp(std::move(req), device_->principal);
    }
    return Router::route(std::move(req));
}

bool Session::serve(HeaderParser& parser) {
    log::Registry::http()->debug("[Session] Request headers: {}", redactedTarget(parser.get().target()));

    // design/core/identity-gates.md: whose request this is, for the vault identity check (access::authenticate attaches
    // the session it resolves).
    const auth::identity::HttpLane identityLane;
    // The device listener: only its lanes, only for a paired device, always as that device's user.
    std::optional<access::DevicePrincipalScope> principalScope;
    std::optional<log::AuditOrigin> origin;
    if (device_) {
        const std::string_view target(parser.get().target().data(), parser.get().target().size());
        auto refuse = [&](const std::string& msg, const status code) {
            auto req = make_request_from_parser(parser);
            auto response = Router::makeErrorResponse(req, msg, code);
            std::visit([](auto& res) { res.keep_alive(false); }, response);
            (void)write_response(std::move(response));
            return false;
        };
        // A linked server: the sealed lane and the object lane alone, never as a user (design/peers/link.md "What it
        // is not given").
        if (device_->connection.linked) {
            ++device_->linkedRequests;
            const bool opaqueLane = protocols::device::peer_opaque::isTarget(target);
            const bool packageLane = protocols::proxy::front::isTarget(target);
            if (!opaqueLane && !packageLane && !protocols::device::peer_object::isTarget(target))
                return refuse("Not found", status::not_found);
            if (stopping()) return false;
            if (packageLane) return handle_peer_proxy(parser);
            return opaqueLane ? handle_peer_opaque(parser) : handle_peer_object(parser);
        }
        const bool transfer = protocols::device::transfer::isTarget(target);
        if (!isDeviceLaneTarget(target) && !isMcpTarget(target) && !transfer)
            return refuse("Not found", status::not_found);
        if (!device_->principal) return refuse("device_unknown: this device is not paired with this node", status::forbidden);
        if (stopping()) return false;
        const auto& peer = *device_->connection.peer;
        // Per request: a keep-alive connection's later requests are held to the same rule as its first.
        if (peer.readOnly() && !isReadOnlyDeviceRequest(parser.get().method(), target))
            return refuse("relay_read_only: a session through Vaulthalla Cloud can only preview and download",
                          status::forbidden);
        namespace device_scope = protocols::device::scope;
        if (const auto effect = device_scope::laneEffect(parser.get().method(), target);
            peer.scoped() && !device_scope::allows(peer.scope, effect)) {
            const auto lane = target.substr(0, target.find('?'));  // never the query: it names files
            ::vh::device::scope_audit::refused(peer, device_->principal->user, "http",
                                               std::string(boost::beast::http::to_string(parser.get().method())) + " " +
                                                   std::string(lane),
                                               effect);
            return refuse("device_scope: this device is limited to " + peer.scope + " access", status::forbidden);
        }
        ::vh::device::touch(peer);
        principalScope.emplace(device_->principal);
        origin.emplace(::vh::device::auditOrigin(peer));
    }

    try {
        if (device_ && protocols::device::transfer::isTarget(
                           std::string_view(parser.get().target().data(), parser.get().target().size())))
            return handle_transfer(parser);
        if (upload::resumable::isPartRequest(parser.get().method(),
                                             std::string_view(parser.get().target().data(), parser.get().target().size())))
            return handle_resumable_part(parser);
        if (upload::Coordinator::isUploadFileRequest(parser.get().method(), parser.get().target()))
            return handle_streaming_upload(parser);
        if (upload::content::isRequest(parser.get().method(),
                                       std::string_view(parser.get().target().data(), parser.get().target().size())))
            return handle_streaming_content(parser);
        const bool hasBody = parser.chunked() || (parser.content_length() && *parser.content_length() > 0);
        if (hasBody && !device_ && !carriesSessionCookie(parser)) {
            auto req = make_request_from_parser(parser);
            auto response = Router::makeErrorResponse(req, "Unauthorized: requires a session", status::unauthorized);
            std::visit([](auto& res) { res.keep_alive(false); }, response);
            (void)write_response(std::move(response));
            return false;
        }
        if (parser.content_length() && *parser.content_length() > maxBufferedBodyBytes()) {
            auto req = make_request_from_parser(parser);
            auto response = Router::makeErrorResponse(req, "Request body exceeds maximum buffered size",
                                                      status::payload_too_large);
            std::visit([](auto& res) { res.keep_alive(false); }, response);
            (void)write_response(std::move(response));
            return false;
        }
        return handle_buffered_request(parser);
    } catch (const std::exception& e) {
        if (stopping()) return false;
        log::Registry::http()->error("[Session] Exception during request handling: {}", e.what());
        auto req = make_request_from_parser(parser);
        return write_response(Router::makeErrorResponse(req, e.what(), statusForException(e))) && req.keep_alive();
    }
}

bool Session::handle_buffered_request(
    boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser
) {
    std::string body;
    std::array<char, kReadBufferBytes> storage{};
    beast::error_code ec;

    while (!parser.is_done() && !stopping()) {
        parser.get().body().data = storage.data();
        parser.get().body().size = storage.size();
        boost::beast::http::read(*stream_, buffer_, parser, ec);

        const auto used = storage.size() - parser.get().body().size;
        if (used > 0) {
            if (body.size() + used > maxBufferedBodyBytes())
                throw std::runtime_error("Request body exceeds maximum buffered size");
            body.append(storage.data(), used);
        }

        if (ec == boost::beast::http::error::need_buffer) {
            ec = {};
            continue;
        }
        if (ec) throw boost::system::system_error(ec);
    }
    if (stopping()) return false;

    auto req = make_request_from_parser(parser, std::move(body));
    const auto keepAlive = req.keep_alive();
    const bool head = req.method() == verb::head;
    auto response = route(std::move(req));
    return write_response(std::move(response), head) && keepAlive;
}

bool Session::handle_streaming_upload(
    boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser
) {
    auto req = make_request_from_parser(parser);
    const auto keepAlive = req.keep_alive();

    upload::Coordinator::FileStream stream;
    try {
        const auto contentLength = parser.content_length();
        stream = upload::Coordinator::instance().beginFile(
            req,
            contentLength ? std::make_optional(static_cast<uint64_t>(*contentLength)) : std::nullopt
        );

        std::array<char, kReadBufferBytes> storage{};
        beast::error_code ec;
        while (!parser.is_done() && !stopping()) {
            parser.get().body().data = storage.data();
            parser.get().body().size = storage.size();
            boost::beast::http::read(*stream_, buffer_, parser, ec);

            const auto used = storage.size() - parser.get().body().size;
            if (used > 0) stream.write(storage.data(), used);

            if (ec == boost::beast::http::error::need_buffer) {
                ec = {};
                continue;
            }
            if (ec) throw boost::system::system_error(ec);
        }
        if (stopping()) throw std::runtime_error("http_session_cancelled");

        auto data = stream.finish();
        return write_response(Router::makeJsonResponse(req, data)) && keepAlive;
    } catch (const std::exception& e) {
        auto why = diag::reasonOf(e);
        // The sender went away, or this server is stopping.
        if (why.code == diag::Code::Unknown && (stopping() || dynamic_cast<const boost::system::system_error*>(&e)))
            why.code = diag::Code::UploadInterrupted;
        stream.fail(e.what(), why);
        if (stopping()) return false;
        auto response = Router::makeErrorResponse(req, e.what(), statusForException(e));
        std::visit([](auto& res) { res.keep_alive(false); }, response);
        (void)write_response(std::move(response));
        return false;
    }
}

// PUT /upload/content: refused (and the connection closed, the body unread) or accepted before the body is read,
// then the body streams into the staging file in kReadBufferBytes chunks: memory stays bounded whatever its size.
bool Session::handle_streaming_content(
    boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser
) {
    auto req = make_request_from_parser(parser);
    const auto keepAlive = req.keep_alive();
    const auto contentLength = parser.chunked() || !parser.content_length()
                                   ? std::optional<uint64_t>{}
                                   : std::make_optional(static_cast<uint64_t>(*parser.content_length()));
    auto begun = upload::content::begin(req, contentLength);
    const auto closeWith = [&](model::preview::Response response) {
        std::visit([](auto& res) { res.keep_alive(false); }, response);
        (void)write_response(std::move(response));
        return false;
    };
    if (begun.refusal) return closeWith(std::move(*begun.refusal));

    try {
        std::array<char, kReadBufferBytes> storage{};
        beast::error_code ec;
        while (!parser.is_done() && !stopping()) {
            parser.get().body().data = storage.data();
            parser.get().body().size = storage.size();
            boost::beast::http::read(*stream_, buffer_, parser, ec);

            const auto used = storage.size() - parser.get().body().size;
            if (used > 0) begun.upload.write(storage.data(), used);

            if (ec == boost::beast::http::error::need_buffer) {
                ec = {};
                continue;
            }
            if (ec) throw boost::system::system_error(ec);
        }
        if (stopping()) return false;
    } catch (const std::exception& e) {
        if (stopping()) return false;
        log::Registry::http()->debug("[Session] /upload/content body failed: {}", e.what());
        return closeWith(Router::makeErrorResponse(req, e.what(), statusForException(e)));
    }

    return write_response(begun.upload.commit(req)) && keepAlive;
}

// GET /transfer/probe, POST /transfer/sink, GET /transfer/source?bytes=<n> (transfer-protocol.md §4). The sink reads
// and discards its body in kReadBufferBytes pieces; the source streams through write_stream (bounded chunks, blocking
// writes with deadlines), so both run at the network's pace with bounded memory and never touch the disk.
bool Session::handle_transfer(HeaderParser& parser) {
    namespace transfer = protocols::device::transfer;
    auto req = make_request_from_parser(parser);
    const auto keepAlive = req.keep_alive();
    const std::string target(req.target());
    const std::string_view path = std::string_view(target).substr(0, target.find('?'));
    const bool hasBody = parser.chunked() || (parser.content_length() && *parser.content_length() > 0);
    const auto error = [&](const status code, const std::string_view errorCode, const std::string& message,
                           const bool close) {
        string_response res{code, req.version()};
        res.set(field::content_type, "application/json");
        if (code == status::too_many_requests) res.set(field::retry_after, "1");
        res.body() = nlohmann::json{{"error", {{"code", errorCode}, {"message", message}}}}.dump();
        res.prepare_payload();
        // A body left unread can't be skipped: the connection ends with the answer.
        res.keep_alive(keepAlive && !close && !hasBody);
        const bool alive = res.keep_alive();
        return write_response(std::move(res)) && alive;
    };

    if (path == "/transfer/probe") {
        if (req.method() != verb::get) return error(status::method_not_allowed, "method_not_allowed", "GET only", false);
        string_response res{status::ok, req.version()};
        res.set(field::content_type, "application/json");
        res.set(field::cache_control, "no-store");
        res.body() = transfer::probeJson();
        res.prepare_payload();
        res.keep_alive(keepAlive && !hasBody);
        const bool alive = res.keep_alive();
        return write_response(std::move(res)) && alive;
    }
    const bool sink = path == "/transfer/sink";
    if (!sink && path != "/transfer/source") return error(status::not_found, "not_found", "Not found", false);
    if (req.method() != (sink ? verb::post : verb::get))
        return error(status::method_not_allowed, "method_not_allowed", sink ? "POST only" : "GET only", false);

    if (sink && parser.content_length() && *parser.content_length() > transfer::kMaxBytes)
        return error(status::payload_too_large, "too_large", "at most 268435456 bytes", true);
    std::optional<uint64_t> bytes;
    if (!sink && !(bytes = transfer::sourceBytes(target)))
        return error(status::bad_request, "bad_request", "bytes must be an integer from 0 to 268435456", false);
    auto slot = transfer::acquire(*device_->connection.peer->deviceRowId);
    if (!slot) return error(status::too_many_requests, "too_many_requests", "at most 2 calibration requests at once", false);

    if (!sink) {
        model::preview::StreamResponse res;
        res.version(req.version());
        res.result(status::ok);
        res.set(field::content_type, "application/octet-stream");
        res.set(field::cache_control, "no-store");
        // The source releases the slot as it produces the last byte (or when the response ends early and drops it).
        res.reader = transfer::randomSource(*bytes, static_cast<uint64_t>(
                                                        std::chrono::steady_clock::now().time_since_epoch().count()),
                                            std::move(slot));
        res.length = *bytes;
        res.keep_alive(keepAlive && !hasBody);
        const bool alive = res.keep_alive();
        return write_response(std::move(res)) && alive;
    }

    std::array<char, kReadBufferBytes> storage{};
    uint64_t received = 0;
    std::optional<std::chrono::steady_clock::time_point> first;
    auto last = std::chrono::steady_clock::now();
    beast::error_code ec;
    try {
        while (!parser.is_done() && !stopping()) {
            parser.get().body().data = storage.data();
            parser.get().body().size = storage.size();
            boost::beast::http::read(*stream_, buffer_, parser, ec);
            if (const auto used = storage.size() - parser.get().body().size; used > 0) {
                last = std::chrono::steady_clock::now();
                if (!first) first = last;
                received += used;
                if (received > transfer::kMaxBytes) {
                    slot.reset();  // like every answer here: free before the client can see it
                    return error(status::payload_too_large, "too_large", "at most 268435456 bytes", true);
                }
            }
            if (ec == boost::beast::http::error::need_buffer) {
                ec = {};
                continue;
            }
            if (ec) throw boost::system::system_error(ec);
        }
    } catch (const std::exception& e) {
        if (stopping()) return false;
        log::Registry::http()->debug("[Session] /transfer/sink body failed: {}", e.what());
        return false;
    }
    if (stopping()) return false;
    slot.reset();
    const auto micros = first ? std::chrono::duration_cast<std::chrono::microseconds>(last - *first).count() : 0;
    string_response res{status::ok, req.version()};
    res.set(field::content_type, "application/json");
    res.set(field::cache_control, "no-store");
    res.set("Server-Timing", "recv;dur=" + std::to_string(micros / 1000) + "." +
                                 std::to_string(1000 + micros % 1000).substr(1));
    res.body() = nlohmann::json{{"bytes", received}, {"server_ms", micros / 1000}}.dump();
    res.prepare_payload();
    res.keep_alive(keepAlive);
    return write_response(std::move(res)) && keepAlive;
}

// GET/HEAD /peer/object/<vault uid>/<object uid>/<generation>: the answer is decided from the header alone (the lane
// takes no body: one is refused and the connection closed), then the sealed bytes stream through write_stream.
bool Session::handle_peer_object(HeaderParser& parser) {
    auto req = make_request_from_parser(parser);
    const auto keepAlive = req.keep_alive();
    const bool head = req.method() == verb::head;
    if (req.method() == verb::put) return handle_peer_object_put(parser);
    if (parser.chunked() || (parser.content_length() && *parser.content_length() > 0)) {
        auto res = Router::makeErrorResponse(req, "The sealed lane takes no request body", status::bad_request);
        std::visit([](auto& r) { r.keep_alive(false); }, res);
        (void)write_response(std::move(res));
        return false;
    }
    model::preview::Response response;
    try {
        response = protocols::device::peer_object::serve(req, *device_->connection.linked);
    } catch (const std::exception& e) {
        if (stopping()) return false;
        // Nothing of the failure crosses to the other server: it is logged here.
        log::Registry::http()->error("[Session] Sealed lane request {} failed: {}", std::string(req.target()), e.what());
        string_response res{status::internal_server_error, req.version()};
        res.set(field::content_type, "application/json");
        res.body() = nlohmann::json{{"error", "Internal error"}, {"code", "internal"}}.dump();
        res.prepare_payload();
        res.keep_alive(false);
        (void)write_response(std::move(res));
        return false;
    }
    return write_response(std::move(response), head) && keepAlive;
}

// GET/HEAD /peer/opaque/<vault uid>/{o/<object id>|m/<generation>}: decided from the header alone (no body: one is
// refused and the connection closed), then the ciphertext streams through write_stream. The connection carries the
// next request when peer_opaque::keepsConnection says so; every request is resolved afresh by serve().
bool Session::handle_peer_opaque(HeaderParser& parser) {
    auto req = make_request_from_parser(parser);
    const bool head = req.method() == verb::head;
    protocols::device::peer_opaque::countRequest(!std::exchange(device_->laneCounted, true));
    if (req.method() == verb::put) return handle_peer_opaque_put(parser);
    if (parser.chunked() || (parser.content_length() && *parser.content_length() > 0)) {
        auto res = Router::makeErrorResponse(req, "The object lane takes a body only with PUT", status::bad_request);
        std::visit([](auto& r) { r.keep_alive(false); }, res);
        (void)write_response(std::move(res));
        return false;
    }
    model::preview::Response response;
    try {
        response = protocols::device::peer_opaque::serve(req, *device_->connection.linked);
    } catch (const std::exception& e) {
        if (stopping()) return false;
        log::Registry::http()->error("[Session] Object lane request {} failed: {}", std::string(req.target()), e.what());
        string_response res{status::internal_server_error, req.version()};
        res.set(field::content_type, "application/json");
        res.body() = nlohmann::json{{"error", "Internal error"}, {"code", "internal"}}.dump();
        res.prepare_payload();
        res.keep_alive(false);
        (void)write_response(std::move(res));
        return false;
    }
    const bool keep = protocols::device::peer_opaque::keepsConnection(req, response, device_->linkedRequests);
    std::visit([keep](auto& r) { r.keep_alive(keep); }, response);
    return write_response(std::move(response), head) && keep;
}

// PUT /peer/opaque/...: the vault's key owner sends an object or a manifest generation. The lane decides from the
// header; the store pulls the body through a BodyStream straight from the socket into its staging file (never the
// whole object in memory), and the first pull sends the 100 Continue the client waits for, so an answer decided
// before (a refusal, an object already held) reaches the client before it sends a byte. The connection carries the
// next request only when the body was read to its end (peer_opaque::keepsConnection, and the parser done): an answer
// given before the body, or after part of it, closes the connection rather than resynchronise; a failed pull drops it
// unanswered.
bool Session::handle_peer_opaque_put(HeaderParser& parser) {
    auto req = make_request_from_parser(parser);
    const auto contentLength = parser.chunked() || !parser.content_length()
                                   ? std::optional<uint64_t>{}
                                   : std::make_optional(static_cast<uint64_t>(*parser.content_length()));
    protocols::device::peer_opaque::BodyStream body(pullBody(parser, req));
    model::preview::Response response;
    bool failed = false;
    try {
        response = protocols::device::peer_opaque::put(req, *device_->connection.linked, contentLength, body);
    } catch (const std::exception& e) {
        log::Registry::http()->error("[Session] Object lane PUT {} failed: {}", std::string(req.target()), e.what());
        response = Router::makeErrorResponse(req, "Internal error", status::internal_server_error);
        failed = true;
    }
    if (body.failed() || stopping()) {
        log::Registry::http()->debug("[Session] Object lane PUT body failed: {}", body.failure());
        return false;  // the owner sends it again
    }
    const bool keep = !failed && parser.is_done() &&
                      protocols::device::peer_opaque::keepsConnection(req, response, device_->linkedRequests, &body,
                                                                      contentLength);
    std::visit([keep](auto& res) { res.keep_alive(keep); }, response);
    return write_response(std::move(response)) && keep;
}

std::function<std::size_t(std::span<char>)> Session::pullBody(HeaderParser& parser, const request& req,
                                                              const std::optional<std::chrono::milliseconds> silence) {
    const bool expectsContinue = boost::beast::iequals(req[field::expect], "100-continue");
    const auto patience = silence.value_or(std::chrono::milliseconds(readTimeoutMs.load()));
    stream_->setTimeout(patience);
    // Beast reads as much at a time as this buffer has room for, and until here that was a header's 8 KiB. On a TLS stream each
    // read is a trip to the listener's threads, so a body would crawl. The parser still limits the next header by itself.
    buffer_.max_size(std::max(buffer_.max_size(), kReadBufferBytes));
    buffer_.reserve(kReadBufferBytes);
    return [this, &parser, patience, version = req.version(), owed = expectsContinue](const std::span<char> out) mutable -> std::size_t {
        if (std::exchange(owed, false)) {
            boost::beast::http::response<boost::beast::http::empty_body> cont{status::continue_, version};
            stream_->setTimeout(std::chrono::milliseconds(writeTimeoutMs.load()));
            beast::error_code ec;
            boost::beast::http::write(*stream_, cont, ec);
            stream_->setTimeout(patience);
            if (ec) throw boost::system::system_error(ec);
        }
        beast::error_code ec;
        while (!parser.is_done()) {
            if (stopping()) throw std::runtime_error("the session is stopping");
            parser.get().body().data = out.data();
            parser.get().body().size = out.size();
            boost::beast::http::read(*stream_, buffer_, parser, ec);
            const auto used = out.size() - parser.get().body().size;
            if (ec == boost::beast::http::error::need_buffer) ec = {};
            if (ec) throw boost::system::system_error(ec);
            if (used > 0) return used;
        }
        return 0;
    };
}

// PUT /peer/proxy/<request> (protocols/proxy/Front.hpp): the bytes go from this connection to a visitor's as they
// come. GET: from a visitor's to this one.
bool Session::handle_peer_proxy(HeaderParser& parser) {
    auto req = make_request_from_parser(parser);
    const auto contentLength = parser.chunked() || !parser.content_length()
                                   ? std::optional<uint64_t>{}
                                   : std::make_optional(static_cast<uint64_t>(*parser.content_length()));
    try {
        auto response = protocols::proxy::front::receive(req, *device_->connection.linked, contentLength,
                                                             pullBody(parser, req, protocols::proxy::front::kSilence));
        // The next one may use the connection when nothing of this one is left in it.
        const bool keep = parser.is_done() && std::visit([](const auto& res) { return res.result() == status::ok; }, response);
        std::visit([keep](auto& res) { res.keep_alive(keep); }, response);
        return write_response(std::move(response)) && keep;
    } catch (const std::exception& e) {
        // The visitor's download has failed by now too: that is how it is told.
        log::Registry::http()->debug("[Session] A body from linked server {} ended early: {}",
                                     device_->connection.linked->peer_id, e.what());
    }
    return false;
}

// PUT /upload/sessions/<id>/files/<file_id>?offset=: every rule is checked from the header (a refusal closes the
// connection with the body unread); an accepted part streams in kReadBufferBytes chunks, encrypted as it arrives.
// PUT /peer/object/...: the vault's mirror sends sealed bytes to this server, its core (design/peers/mirror.md "A change
// made on the mirror" step 2). Decided from the header, then the body streams to a private file in the vault's staging
// directory, then it is verified and kept (protocols::device::peer_object::finishPut). The connection closes after.
bool Session::handle_peer_object_put(HeaderParser& parser) {
    auto req = make_request_from_parser(parser);
    const auto contentLength = parser.chunked() || !parser.content_length()
                                   ? std::optional<uint64_t>{}
                                   : std::make_optional(static_cast<uint64_t>(*parser.content_length()));
    const auto closeWith = [&](model::preview::Response response) {
        std::visit([](auto& res) { res.keep_alive(false); }, response);
        (void)write_response(std::move(response));
        return false;
    };
    auto begun = protocols::device::peer_object::beginPut(req, *device_->connection.linked, contentLength);
    if (begun.refusal) return closeWith(std::move(*begun.refusal));
    const auto& target = begun.target;
    const int fd = ::open(target.receiving.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return closeWith(Router::makeErrorResponse(req, "Internal error", status::internal_server_error));
    bool ok = true;
    uint64_t written = 0;
    try {
        std::array<char, kReadBufferBytes> storage{};
        beast::error_code ec;
        while (!parser.is_done() && !stopping()) {
            parser.get().body().data = storage.data();
            parser.get().body().size = storage.size();
            boost::beast::http::read(*stream_, buffer_, parser, ec);
            const auto used = storage.size() - parser.get().body().size;
            for (std::size_t done = 0; done < used;) {
                const auto n = ::write(fd, storage.data() + done, used - done);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    throw std::system_error(errno, std::generic_category(), "write staged bytes");
                }
                done += static_cast<std::size_t>(n);
            }
            written += used;
            if (written > target.sealed_size) throw std::runtime_error("more bytes than announced");
            if (ec == boost::beast::http::error::need_buffer) {
                ec = {};
                continue;
            }
            if (ec) throw boost::system::system_error(ec);
        }
        if (stopping()) ok = false;
        if (vh::platform::durable::sync(fd) != 0) ok = false;
    } catch (const std::exception& e) {
        log::Registry::http()->debug("[Session] Sealed lane PUT body failed: {}", e.what());
        ok = false;
    }
    ::close(fd);
    if (!ok) {
        std::error_code ignored;
        std::filesystem::remove(target.receiving, ignored);
        return false;  // the mirror sends them again
    }
    model::preview::Response response;
    try {
        response = protocols::device::peer_object::finishPut(req, target);
    } catch (const std::exception& e) {
        log::Registry::http()->error("[Session] Sealed lane PUT {} failed: {}", std::string(req.target()), e.what());
        std::error_code ignored;
        std::filesystem::remove(target.receiving, ignored);
        return closeWith(Router::makeErrorResponse(req, "Internal error", status::internal_server_error));
    }
    return closeWith(std::move(response));
}

bool Session::handle_resumable_part(
    boost::beast::http::request_parser<boost::beast::http::buffer_body>& parser
) {
    auto req = make_request_from_parser(parser);
    const auto keepAlive = req.keep_alive();
    const auto contentLength = parser.chunked() || !parser.content_length()
                                   ? std::optional<uint64_t>{}
                                   : std::make_optional(static_cast<uint64_t>(*parser.content_length()));
    if (const auto through = access::throughOf(req)) {
        if (!contentLength) {
            (void)write_response(handler::jsonError(req, status::length_required, "length_required", "Content-Length is required"));
            return false;
        }
        // Read on the thread that hands it on, while this one waits for the answer.
        const auto pull = pullBody(parser, req);
        auto response = handler::throughPage(req, *through, *contentLength, [&pull](const std::span<char> out) { return pull(out); });
        // An answer before the end of it, because the other server is away for instance: nginx, in the middle of sending the rest, would
        // take a closed connection for a failure of its own and never look at the answer. A part is some MiB.
        try {
            std::vector<char> rest(kReadBufferBytes);
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(20);
            while (!parser.is_done() && !stopping() && std::chrono::steady_clock::now() < until && pull(rest) > 0) {}
        } catch (const std::exception& e) {
            log::Registry::http()->debug("[Session] The rest of a refused part didn't come: {}", e.what());
            return false;
        }
        const bool keep = keepAlive && parser.is_done();
        std::visit([keep](auto& res) { res.keep_alive(keep); }, response);
        return write_response(std::move(response)) && keep;
    }
    auto begun = upload::resumable::beginPart(req, contentLength);
    const auto closeWith = [&](model::preview::Response response) {
        std::visit([](auto& res) { res.keep_alive(false); }, response);
        (void)write_response(std::move(response));
        return false;
    };
    if (begun.refusal) return closeWith(std::move(*begun.refusal));

    const bool shared = access::isOwnShare(req);
    std::chrono::nanoseconds receive{0};
    try {
        std::array<char, kReadBufferBytes> storage{};
        beast::error_code ec;
        while (!parser.is_done() && !stopping()) {
            parser.get().body().data = storage.data();
            parser.get().body().size = storage.size();
            const auto t0 = std::chrono::steady_clock::now();
            boost::beast::http::read(*stream_, buffer_, parser, ec);
            receive += std::chrono::steady_clock::now() - t0;

            const auto used = storage.size() - parser.get().body().size;
            if (used > 0) begun.part.write(storage.data(), used);
            if (shared) share::traffic::add({}, used);

            if (ec == boost::beast::http::error::need_buffer) {
                ec = {};
                continue;
            }
            if (ec) throw boost::system::system_error(ec);
        }
        if (stopping()) return false;
    } catch (const boost::system::system_error& e) {
        log::Registry::http()->debug("[Session] /upload/sessions part body failed: {}", e.what());
        return false;  // the client went away: nothing is recorded, the range is free again
    } catch (const std::exception& e) {
        if (stopping()) return false;
        return closeWith(upload::resumable::errorResponse(req, e));
    }

    return write_response(begun.part.finish(req, receive)) && keepAlive;
}

bool Session::write_response(model::preview::Response&& response, const bool headRequest) {
    if (stopping()) return false;

    if (auto* streaming = std::get_if<model::preview::StreamResponse>(&response))
        return write_stream(std::move(*streaming));

    stream_->setTimeout(std::chrono::milliseconds(writeTimeoutMs.load()));
    beast::error_code ec;
    std::visit([this, &ec, headRequest](auto&& res) {
        using T = std::decay_t<decltype(res)>;
        if constexpr (!std::is_same_v<T, model::preview::StreamResponse>) {
            if (headRequest) {
                // HEAD: the same status and headers (including Content-Length) as GET, no body.
                boost::beast::http::serializer<false, typename T::body_type, typename T::fields_type> sr{res};
                boost::beast::http::write_header(*stream_, sr, ec);
            } else {
                boost::beast::http::write(*stream_, res, ec);
            }
        }
    }, response);

    if (ec) {
        log::Registry::http()->debug("[Session] Write error: {}", ec.message());
        return false;
    }
    return true;
}

bool Session::write_stream(model::preview::StreamResponse&& response) {
    namespace bhttp = boost::beast::http;
    using Why = model::preview::StreamEnd::Why;
    const auto onFinish = std::move(response.onFinish);
    const auto onSent = std::move(response.onSent);
    const auto mayContinue = std::move(response.mayContinue);
    const auto finish = [&onFinish](const uint64_t sent, const Why why) {
        if (!onFinish) return;
        try {
            onFinish({.sent = sent, .why = why});
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[Session] Stream completion hook failed: {}", e.what());
        }
    };

    const auto reader = std::move(response.reader);
    const auto offset = response.offset;
    const auto length = response.length;
    const auto headOnly = response.headOnly;
    const bool keepAlive = response.keepAlive;

    bhttp::response<bhttp::buffer_body> res{std::move(static_cast<bhttp::response_header<>&>(response))};
    res.keep_alive(keepAlive);
    const bool hasBody = !headOnly && reader && length > 0;
    if (res.result() != status::not_modified) res.content_length(length);
    res.body().data = nullptr;
    res.body().size = 0;
    res.body().more = hasBody;

    bhttp::response_serializer<bhttp::buffer_body> serializer{res};
    stream_->setTimeout(std::chrono::milliseconds(writeTimeoutMs.load()));
    beast::error_code ec;

    if (!hasBody) {
        if (headOnly) bhttp::write_header(*stream_, serializer, ec);
        else bhttp::write(*stream_, serializer, ec);
        finish(0, ec ? Why::Left : Why::Sent);
        return !ec;
    }

    bhttp::write_header(*stream_, serializer, ec);
    if (ec) {
        finish(0, Why::Left);
        return false;
    }

    std::vector<uint8_t> chunk(static_cast<std::size_t>(std::min<uint64_t>(kStreamChunkBytes, length)));
    uint64_t sent = 0;
    auto why = Why::Sent;
    const auto refused = [&] { return mayContinue && !mayContinue(); };
    const auto ended = [&] { return stopping() || refused(); };
    reader->interruptWith(ended);
    try {
        while (sent < length) {
            if (ended()) {
                why = stopping() ? Why::Stopping : Why::Refused;
                break;
            }
            const auto want = static_cast<std::size_t>(std::min<uint64_t>(chunk.size(), length - sent));
            const auto n = reader->read(offset + sent, std::span<uint8_t>(chunk.data(), want));
            if (n == 0) throw std::runtime_error("content ended before its declared length");

            res.body().data = chunk.data();
            res.body().size = n;
            res.body().more = sent + n < length;
            bhttp::write(*stream_, serializer, ec);
            if (ec == bhttp::error::need_buffer) ec = {};
            if (ec) {
                // Client went away or stalled past the deadline: stop reading/decrypting.
                why = ec == boost::asio::error::timed_out ? Why::Stalled : Why::Left;
                break;
            }
            sent += n;
            if (onSent) onSent(sent);
        }
    } catch (const std::exception& e) {
        // The status line is already out: the only honest signal left is a truncated body + closed connection.
        log::Registry::http()->warn("[Session] Aborting stream after {} of {} bytes: {}", sent, length, e.what());
        why = stopping() ? Why::Stopping : refused() ? Why::Refused : Why::Failed;
    }
    std::fill(chunk.begin(), chunk.end(), uint8_t{0});
    reader->interruptWith({});

    finish(sent, why);
    return why == Why::Sent;
}

void Session::do_close() {
    stopRequested_.store(true, std::memory_order_release);
    std::scoped_lock lock(socketMutex_);
    nativeHandle_.store(-1, std::memory_order_release);
    beast::error_code ec;
    if (socket_) {
        socket_->shutdown(tcp::socket::shutdown_both, ec);
        ec.clear();
        socket_->close(ec);
        return;
    }
    if (device_ && device_->connection.transport) {
        // No op is in flight (each call waited for its own); the socket is closed on its strand.
        auto transport = device_->connection.transport;
        boost::asio::dispatch(transport->ws.get_executor(), [transport] {
            boost::system::error_code ignored;
            auto& socket = beast::get_lowest_layer(transport->ws);
            socket.shutdown(tcp::socket::shutdown_both, ignored);
            socket.close(ignored);
        });
    }
}

} // namespace vh::protocols::http
