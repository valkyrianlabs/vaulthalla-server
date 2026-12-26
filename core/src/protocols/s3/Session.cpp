#include "protocols/s3/Session.hpp"

#include "config/Registry.hpp"
#include "crypto/ScratchFile.hpp"
#include "log/Registry.hpp"
#include "protocols/s3/RequestBody.hpp"
#include "protocols/s3/Xml.hpp"
#include "storage/DiskSpace.hpp"

#include <algorithm>
#include <array>
#include <boost/system/system_error.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace vh::protocols::s3 {

namespace {
constexpr std::size_t kReadBufferBytes = 64u * 1024u;
constexpr std::size_t kMaxBufferedBodyBytes = 16u * 1024u * 1024u;
constexpr uint64_t kAskDiskEvery = 16ull * 1024 * 1024;
// One chunk of a streamed GET: what a request holds of its object at a time (as the web download does).
constexpr std::size_t kStreamChunkBytes = ObjectContent::kFirstBytes;

std::atomic<uint64_t> g_totalRequests{0};
std::atomic<uint64_t> g_failedRequests{0};

[[nodiscard]] SessionLifetimes& sessionLifetimes() {
    static SessionLifetimes value;
    return value;
}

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
        std::remove_if(sessions.begin(), sessions.end(), [](const std::weak_ptr<Session>& session) {
            return session.expired();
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

std::string lower(std::string value) {
    std::ranges::transform(value, value.begin(), [](const unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::string headerValue(const http::request_header<>& header, const std::string& name) {
    const auto wanted = lower(name);
    for (const auto& field : header) {
        if (lower(std::string(field.name_string())) == wanted) return std::string(field.value());
    }
    return {};
}

// What the timed stream needs of its socket (it waits itself, so the socket must not), and no Nagle delay: a header
// and its body leave as two writes.
void prepareSocket(tcp::socket& socket) {
    beast::error_code ignored;
    socket.non_blocking(true, ignored);
    socket.set_option(tcp::no_delay(true), ignored);
}

bool shouldStreamBody(const http::request_header<>& header) {
    if (header.method() != http::verb::put) return false;
    if (!headerValue(header, "x-amz-copy-source").empty()) return false;
    const auto transferEncoding = lower(headerValue(header, "transfer-encoding"));
    return header.find(http::field::content_length) != header.end() || transferEncoding.contains("chunked");
}

} // namespace

Session::Session(tcp::socket socket, const std::chrono::milliseconds idleTimeout)
    : lifetime_(sessionLifetimes()), socket_(std::move(socket)), idleTimeout_(idleTimeout), io_(socket_) {
    buffer_.max_size(64u * 1024u);
    nativeHandle_.store(socket_.native_handle(), std::memory_order_release);
    io_.setTimeout(idleTimeout_);
    prepareSocket(socket_);
}

std::shared_ptr<Session> Session::open(tcp::socket socket) {
    auto session = std::make_shared<Session>(std::move(socket));
    registerActiveSession(session);
    return session;
}

bool Session::waitUntilNoneAlive(const std::chrono::milliseconds timeout) {
    return sessionLifetimes().waitUntilNoneAlive(timeout);
}

void Session::run() {
    const auto self = shared_from_this();

    while (!stopRequested_.load(std::memory_order_acquire) && readOne()) {}

    close();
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
        for (const auto& weak : activeSessions()) {
            if (auto session = weak.lock()) sessions.push_back(std::move(session));
        }
    }

    for (const auto& session : sessions) {
        if (session) session->cancel();
    }
}

Session::Metrics Session::metrics() noexcept {
    return {
        .activeSessions = sessionLifetimes().live(),
        .totalRequests = g_totalRequests.load(std::memory_order_relaxed),
        .failedRequests = g_failedRequests.load(std::memory_order_relaxed)
    };
}

bool Session::readOne() {
    if (stopRequested_.load(std::memory_order_acquire)) return false;

    http::request_parser<http::buffer_body> parser;
    parser.body_limit(static_cast<uint64_t>(config::Registry::get().s3_gateway.max_body_size_bytes));

    beast::error_code ec;
    http::read_header(io_, buffer_, parser, ec);
    if (ec == http::error::end_of_stream || ec == boost::asio::error::eof) return false;
    // A connection kept open after its last request and now past the idle timeout, or dropped by its client before
    // another request (rclone does at every seek): routine, nothing to answer, and not a failed request.
    if (buffer_.size() == 0 && (ec == boost::asio::error::timed_out || ec == boost::asio::error::connection_reset))
        return false;

    if (ec) {
        if (!stopRequested_.load(std::memory_order_acquire)) {
            const auto& header = parser.get();
            log::Registry::runtime()->warn("[S3Gateway] Request read failed: {}", ec.message());
            g_failedRequests.fetch_add(1, std::memory_order_relaxed);
            if (ec == http::error::body_limit)
                return writeReadError(header, http::status::payload_too_large, "EntityTooLarge",
                                      "Request body exceeds configured S3 gateway limit");
        }
        return false;
    }

    try {
        if (shouldStreamBody(parser.get()))
            return handleStreamedRequest(parser);
        return handleBufferedRequest(parser);
    } catch (const boost::system::system_error& e) {
        if (stopRequested_.load(std::memory_order_acquire)) return false;
        log::Registry::runtime()->warn("[S3Gateway] Request handling failed: {}", e.what());
        g_failedRequests.fetch_add(1, std::memory_order_relaxed);
        return false;
    } catch (const std::exception& e) {
        log::Registry::runtime()->error("[S3Gateway] Session request failed: {}", e.what());
        g_failedRequests.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
}

Router::Request Session::makeRequestFromParser(
    const http::request_parser<http::buffer_body>& parser,
    std::string body) {
    const auto& src = parser.get();
    Router::Request request{src.method(), src.target(), src.version()};
    for (const auto& field : src)
        request.insert(field.name_string(), field.value());
    request.keep_alive(src.keep_alive());
    request.body() = std::move(body);
    return request;
}

bool Session::handleBufferedRequest(http::request_parser<http::buffer_body>& parser) {
    std::string body;
    std::array<char, kReadBufferBytes> storage{};
    beast::error_code ec;

    while (!parser.is_done() && !stopRequested_.load(std::memory_order_acquire)) {
        parser.get().body().data = storage.data();
        parser.get().body().size = storage.size();
        http::read(io_, buffer_, parser, ec);

        const auto used = storage.size() - parser.get().body().size;
        if (used > 0) {
            if (body.size() > kMaxBufferedBodyBytes - used) {
                (void)writeReadError(parser.get(), http::status::payload_too_large, "EntityTooLarge",
                                     "Request body is too large for a buffered S3 control request");
                return false;
            }
            body.append(storage.data(), used);
        }

        if (ec == http::error::need_buffer) {
            ec = {};
            continue;
        }
        if (ec) throw boost::system::system_error(ec);
    }

    if (stopRequested_.load(std::memory_order_acquire)) return false;

    auto request = makeRequestFromParser(parser, std::move(body));
    const auto keepAlive = request.keep_alive();
    g_totalRequests.fetch_add(1, std::memory_order_relaxed);

    return writeAnswer(router_.answer(std::move(request))) && keepAlive;
}

bool Session::handleStreamedRequest(http::request_parser<http::buffer_body>& parser) {
    const auto refuse = [&] {
        log::Registry::runtime()->warn("[S3Gateway] Refused a request body: no disk space");
        (void)writeReadError(parser.get(), http::status::insufficient_storage, "InsufficientStorage",
                             "This server has no disk space for new objects");
        return false;
    };
    const auto announced = parser.content_length();
    if (!storage::disk::fitsStaged(announced ? *announced : 1)) return refuse();

    // The body is staged as ciphertext under the process key (#345) and gone with its last reference: on every
    // return, and with any exception.
    ensureRequestBodyRoot();
    const auto tempPath = requestBodyRoot() / (boost::uuids::to_string(boost::uuids::random_generator()()) + ".body");
    auto file = std::make_shared<crypto::ScratchFile>(tempPath);

    BodyHash rawHash;
    uint64_t bytes = 0;

    std::array<char, kReadBufferBytes> storage{};
    beast::error_code ec;

    while (!parser.is_done() && !stopRequested_.load(std::memory_order_acquire)) {
        parser.get().body().data = storage.data();
        parser.get().body().size = storage.size();
        http::read(io_, buffer_, parser, ec);

        const auto used = storage.size() - parser.get().body().size;
        if (used > 0) {
            // Again now and then: a body needn't announce its length, and others are staged at the same time.
            if (bytes % kAskDiskEvery < used && !storage::disk::fitsStaged(used)) return refuse();
            file->append({reinterpret_cast<const uint8_t*>(storage.data()), used});
            rawHash.update(storage.data(), used);
            bytes += static_cast<uint64_t>(used);
        }

        if (ec == http::error::need_buffer) {
            ec = {};
            continue;
        }
        if (ec) throw boost::system::system_error(ec);
    }

    if (stopRequested_.load(std::memory_order_acquire)) return false;
    file->flush();

    auto request = makeRequestFromParser(parser);
    const auto keepAlive = request.keep_alive();
    auto payload = rawHash.finish(bytes);
    payload.file = std::move(file);
    if (isAwsChunked(request)) {
        // Router::route decodes it (signed chunks only after authenticating) into a scratch file here.
        auto decodedPath = tempPath;
        decodedPath.concat(".decoded");
        payload.aws_chunked_decode_to = std::move(decodedPath);
    }

    g_totalRequests.fetch_add(1, std::memory_order_relaxed);
    return writeAnswer(router_.answer(std::move(request), std::move(payload))) && keepAlive;
}

bool Session::writeAnswer(Router::Answer&& answer) {
    if (!answer.stream) return writeResponse(std::move(answer.response));
    return writeStream(std::move(answer.response), std::move(*answer.stream));
}

Session::StreamOutcome Session::sendStream(tcp::socket& socket, http::response_header<>&& head,
                                           ObjectContent& content, const std::atomic<bool>& stop,
                                           const std::chrono::milliseconds stallAfter) {
    StreamOutcome out;
    const auto length = content.length;
    if (stop.load(std::memory_order_acquire)) return out;
    ::vh::protocols::http::TimedStream io{socket};
    io.setTimeout(stallAfter);
    prepareSocket(socket);

    http::response<http::buffer_body> response{std::move(head)};
    response.body().data = nullptr;
    response.body().size = 0;
    response.body().more = true;
    http::response_serializer<http::buffer_body> serializer{response};
    beast::error_code ec;

    // The leading bytes were read when the object was opened; their buffer then takes every later chunk.
    auto chunk = std::move(content.first);
    content.first.clear();
    auto have = chunk.size();
    try {
        while (!ec && out.sent < length && !stop.load(std::memory_order_acquire)) {
            if (have == 0) {
                chunk.resize(static_cast<std::size_t>(std::min<uint64_t>(kStreamChunkBytes, length - out.sent)));
                have = content.read(out.sent, chunk);
            }
            response.body().data = chunk.data();
            response.body().size = have;
            response.body().more = out.sent + have < length;
            http::write(io, serializer, ec);
            if (ec == http::error::need_buffer) ec = {};
            if (!ec) out.sent += have;
            have = 0;
        }
    } catch (const std::exception& e) {
        // The status line is out: all that is left is to stop short and close the connection.
        out.failed = true;
        out.error = e.what();
    }
    std::ranges::fill(chunk, uint8_t{0});
    content.reader.reset();   // nothing more is read

    out.complete = !out.failed && !ec && out.sent == length;
    if (!out.complete && !out.failed) out.error = ec ? ec.message() : std::string{"stopping"};
    return out;
}

bool Session::writeStream(Router::Response&& head, Router::BodyStream&& stream) {
    const auto length = stream.content.length;
    const auto out = sendStream(socket_, std::move(static_cast<http::response_header<>&>(head)), stream.content,
                                stopRequested_, idleTimeout_);
    if (stream.finish) {
        try {
            stream.finish(out.complete, out.failed);
        } catch (const std::exception& e) {
            log::Registry::runtime()->warn("[S3Gateway] GET completion failed: {}", e.what());
        }
    }
    if (out.failed) {
        g_failedRequests.fetch_add(1, std::memory_order_relaxed);
        log::Registry::runtime()->warn("[S3Gateway] Aborted a GET after {} of {} bytes: {}", out.sent, length, out.error);
    } else if (!out.complete && !stopRequested_.load(std::memory_order_acquire)) {
        // A client that closes mid-object is routine: rclone does at every seek.
        log::Registry::runtime()->debug("[S3Gateway] GET ended after {} of {} bytes: {}", out.sent, length, out.error);
    }
    return out.complete;
}

bool Session::writeResponse(Router::Response&& response) {
    if (stopRequested_.load(std::memory_order_acquire)) return false;

    beast::error_code ec;
    http::write(io_, response, ec);
    if (ec) {
        if (!stopRequested_.load(std::memory_order_acquire))
            log::Registry::runtime()->warn("[S3Gateway] Response write failed: {}", ec.message());
        return false;
    }

    if (static_cast<unsigned>(response.result_int()) >= 400)
        g_failedRequests.fetch_add(1, std::memory_order_relaxed);

    return true;
}

bool Session::writeReadError(const http::request_header<>& header, const http::status status,
                             const std::string& code, const std::string& message) {
    Router::Request request{header.method(), header.target(), header.version()};
    request.keep_alive(false);
    Router::Response response{status, header.version()};
    response.set(http::field::server, "VaulthallaS3Gateway");
    response.set(http::field::content_type, "application/xml");
    response.set(http::field::cache_control, Router::kCacheControl);
    response.body() = xml::error(code, message, std::string(header.target()), "");
    response.keep_alive(false);
    response.prepare_payload();
    return writeResponse(std::move(response));
}

void Session::close() noexcept {
    stopRequested_.store(true, std::memory_order_release);
    std::scoped_lock lock(socketMutex_);
    nativeHandle_.store(-1, std::memory_order_release);
    beast::error_code ec;
    socket_.shutdown(tcp::socket::shutdown_both, ec);
    ec.clear();
    socket_.close(ec);
}

} // namespace vh::protocols::s3
