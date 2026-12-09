#pragma once

#include "peer/Fwd.hpp"
#include "protocols/http/Router.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <istream>
#include <optional>
#include <span>
#include <streambuf>
#include <string>
#include <string_view>

// The encrypted mirror's object lane on the device listener (#554 slice D; peer/OpaqueClient.hpp has the addresses,
// the facts and the status mapping): the hosting half. A linked server's HTTP session hands it every
// /peer/opaque/... request; nothing here touches a socket, so the whole of it runs in tests with a request, the
// caller's principal and a body stream.
//
// Every answer is decided per request: the caller's `peer` row as it is now (revoked, or its key replaced: 403
// peer_revoked), the address (400 invalid), the vault (404 not_found unless it is a live opaque vault whose recorded
// key owner is the row's node id and whose recorded key fingerprint is of an attestation key pinned in the row,
// mirror::opaque::isPinnedFingerprint: an unknown uid, another kind of vault and another caller get the same bytes), then
// the store (vault/opaque/Store.hpp), whose refusals map through peer::opaque::statusFor. The store's own messages
// name this node's vault ids and never leave it: each code has a fixed message here.
namespace vh::protocols::device::peer_opaque {

// "/peer/opaque/…" (any target the lane would have to answer, malformed ones included).
[[nodiscard]] bool isTarget(std::string_view target) noexcept;

// GET and HEAD: the object's or generation's ciphertext as held (handler::serve: one range, If-Range on the ETag, 416,
// HEAD), Cache-Control no-store. Any other method: 405 (PUT goes to put()).
[[nodiscard]] http::model::preview::Response serve(const http::request& req, const vh::peer::Principal& caller);

// The request body, pulled on demand: `pull` fills the span it is given and returns how many bytes (0 at the end of
// the body) or throws when the connection fails. Nothing is pulled until the store wants bytes, so an answer decided
// before (a refusal, an object already held) leaves the body unread; the HTTP session sends its 100 Continue from
// the first pull. A failed pull ends the stream (eof) and is remembered: the session then drops the connection
// rather than answer.
class BodyStream : public std::istream {
public:
    using Pull = std::function<std::size_t(std::span<char>)>;
    explicit BodyStream(Pull pull);
    BodyStream(const BodyStream&) = delete;
    BodyStream& operator=(const BodyStream&) = delete;

    [[nodiscard]] bool failed() const noexcept { return buf_.failed; }
    [[nodiscard]] const std::string& failure() const noexcept { return buf_.failure; }
    [[nodiscard]] uint64_t pulled() const noexcept { return buf_.pulled; }

private:
    struct Buf final : std::streambuf {
        explicit Buf(Pull p) : pull(std::move(p)) {}
        int_type underflow() override;
        Pull pull;
        std::array<char, 64 * 1024> buffer{};
        bool failed{false};
        std::string failure{};
        uint64_t pulled{0};
    };
    Buf buf_;
};

// PUT: an object or a generation from the vault's key owner. `contentLength` is the request's (required: a chunked
// body is refused). The header decides first (row, address, vault, facts, length, and for a generation the head);
// then the store reads `body`: 201 {"outcome": "stored"} or 200 {"outcome": "already_held"} for an object (no byte
// read), 201 {"generation", "hash", "size"} for a generation; or the refusal.
[[nodiscard]] http::model::preview::Response put(const http::request& req, const vh::peer::Principal& caller,
                                                 std::optional<uint64_t> contentLength, BodyStream& body);

// ---- one kept connection (HTTP/1.1 keep-alive on a linked server's lane connection)
//
// A linked server's connection may carry several lane requests, each answered as above on its own: who the caller
// is, the vault, its owner, its pinned key and whether the copy is closed are decided again for every request, never
// once for the connection. These bound what a kept connection can hold on to; each request keeps the session's own
// read and write inactivity limits, and unlinking still closes it (peer_object::track).

// How long the session waits for the next request on a kept connection: the device listener's keep-alive wait.
inline constexpr std::chrono::seconds kIdleTimeout{20};
// Requests one connection carries before it closes (the last answer says Connection: close); the next one dials again
// through the listener, which authorizes the key afresh. About one page of the publisher's instructions' worth.
inline constexpr unsigned kMaxRequestsPerConnection = 1000;

// Whether the connection may carry another request after answering `req` with `res`: the request did not ask to
// close, fewer than kMaxRequestsPerConnection have been served on it (`served`: this one included), the answer is not
// peer_revoked, and for a PUT (`body` given) its body was read to the end without failing: a body left unread or
// half read can't be skipped reliably, so the connection closes rather than resynchronise.
[[nodiscard]] bool keepsConnection(const http::request& req, const http::model::preview::Response& res, unsigned served,
                                   const BodyStream* body = nullptr,
                                   std::optional<uint64_t> contentLength = std::nullopt);

// Counts since start, for tests and the docs' figures: linked-server connections that carried a lane request, and the
// lane requests (both kept by the HTTP session).
struct Counters {
    uint64_t connections{0};
    uint64_t requests{0};
};
[[nodiscard]] Counters counters() noexcept;
void countRequest(bool firstOnConnection) noexcept;

}
