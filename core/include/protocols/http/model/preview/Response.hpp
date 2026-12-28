#pragma once

#include "storage/Fwd.hpp"

#include <boost/beast/http.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <variant>

namespace vh::protocols::http::model::preview {

namespace http = boost::beast::http;

// How a body ended.
struct StreamEnd {
    enum class Why {
        Sent,      // all of it went out
        Left,      // the client closed the connection, or it broke off
        Stalled,   // the client took nothing for too long
        Refused,   // mayContinue said no
        Stopping,  // this server stops
        Failed,    // the content couldn't be read
    };
    uint64_t sent{};
    Why why{Why::Sent};
    [[nodiscard]] bool complete() const { return why == Why::Sent; }
};

// A body produced incrementally from a PlaintextReader: the session writes the header, then pulls bounded
// chunks (TCP backpressure via blocking writes with timeouts) and stops at the first write error, so a client
// that goes away stops the read/decrypt work. Content-Length must already be set to `length`.
struct StreamResponse : http::response_header<> {
    std::shared_ptr<storage::PlaintextReader> reader;  // null when there is no body (HEAD, 304, empty)
    uint64_t offset{};
    uint64_t length{};
    bool headOnly{false};
    // Called once when the response ends: bytes of body sent, and why it ended.
    std::function<void(const StreamEnd& end)> onFinish;
    // Called after every chunk with what went out so far (so it must be cheap).
    std::function<void(uint64_t sent)> onSent;
    // Asked before every chunk (so it must be cheap): false ends the response where it is, and the client sees a failed
    // download. Unset: nothing can end it.
    std::function<bool()> mayContinue;
    bool keepAlive{true};

    // The subset of http::message the router and session use, so std::visit over Response stays uniform.
    void keep_alive(const bool value) { keepAlive = value; }
    [[nodiscard]] bool keep_alive() const { return keepAlive; }
};

using Response = std::variant<
    http::response<http::vector_body<uint8_t>>,
    http::response<http::file_body>,
    http::response<http::string_body>,
    StreamResponse
>;

}
