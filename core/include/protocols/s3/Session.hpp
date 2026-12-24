#pragma once

#include "protocols/http/ByteStream.hpp"
#include "protocols/s3/Router.hpp"
#include "protocols/SessionLifetimes.hpp"

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace vh::protocols::s3 {

namespace beast = boost::beast;
namespace http = beast::http;
using tcp = boost::asio::ip::tcp;

class Session : public std::enable_shared_from_this<Session> {
public:
    struct Metrics {
        uint64_t activeSessions = 0;
        uint64_t totalRequests = 0;
        uint64_t failedRequests = 0;
    };

    // A connection that neither sends nor takes a byte for this long is closed, and its worker is free again: a
    // connection kept open after its last request, an upload that stops, a client that stops reading its answer
    // (a paused player: its mount reads on with a new request). The socket options the gateway used to set for this
    // (SO_RCVTIMEO, SO_SNDTIMEO) never ended a connection: asio's blocking calls wait again when they expire.
    static constexpr std::chrono::seconds kIdleTimeout{60};

    explicit Session(tcp::socket socket, std::chrono::milliseconds idleTimeout = kIdleTimeout);

    // A session for an accepted socket, registered so cancelAllActive() reaches it even before a pool thread runs it.
    [[nodiscard]] static std::shared_ptr<Session> open(tcp::socket socket);

    void run();
    void cancel() noexcept;

    static void cancelAllActive() noexcept;
    // True once every session object (and so every socket) is gone; false if the timeout passed first.
    [[nodiscard]] static bool waitUntilNoneAlive(std::chrono::milliseconds timeout);
    static Metrics metrics() noexcept;

    // How a streamed body ended. Unless `complete`, the connection must be closed: the client then has fewer bytes
    // than Content-Length promised and reads that as a failure, never as the object.
    struct StreamOutcome {
        uint64_t sent{};
        bool complete{};   // every byte went out
        bool failed{};     // the content could not be read (`error` says why)
        std::string error;
    };
    // Sends `head`, then `content` one chunk (ObjectContent::kFirstBytes) at a time, each read only when the one
    // before it has been written, so a client that goes away, or takes nothing for `stallAfter`, stops the reading
    // there, and an object of any size costs one chunk of memory. Checks `stop` between chunks.
    static StreamOutcome sendStream(tcp::socket& socket, http::response_header<>&& head, ObjectContent& content,
                                    const std::atomic<bool>& stop,
                                    std::chrono::milliseconds stallAfter = kIdleTimeout);

private:
    bool readOne();
    bool handleBufferedRequest(http::request_parser<http::buffer_body>& parser);
    bool handleStreamedRequest(http::request_parser<http::buffer_body>& parser);
    bool writeAnswer(Router::Answer&& answer);
    bool writeResponse(Router::Response&& response);
    bool writeStream(Router::Response&& head, Router::BodyStream&& stream);
    bool writeReadError(const http::request_header<>& header, http::status status, const std::string& code,
                        const std::string& message);
    void close() noexcept;

    static Router::Request makeRequestFromParser(
        const http::request_parser<http::buffer_body>& parser,
        std::string body = {});

    SessionLifetimes::Token lifetime_;   // first: released after socket_ is destroyed
    tcp::socket socket_;
    std::chrono::milliseconds idleTimeout_;
    ::vh::protocols::http::TimedStream io_;   // every read and write of socket_ goes through it
    beast::flat_buffer buffer_;
    Router router_;
    std::atomic<bool> stopRequested_{false};
    std::atomic<int> nativeHandle_{-1};
    std::mutex socketMutex_;
};

} // namespace vh::protocols::s3
