#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "peer/Fwd.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boost::asio::ssl { class context; }

// The sealed lane (design/peers/mirror.md "Contents"): one file generation's sealed bytes, exactly as they sit on the
// serving server's disk, fetched from a linked server's device listener over a separate connection with the link's
// pins. The address names the content by permanent ids:
//
//   GET /peer/object/<vault uid>/<object uid>/<generation>
//
// the uids in their text form (lower-case Crockford base32, vl::keykit), the generation as the unpadded base64url of
// its bytes (files.encryption_iv decoded; "" for an empty plain file). The answer carries the sealed length, the
// generation as the entity tag ("<base64url>", quoted) and one byte range over sealed offsets (206), so an interrupted
// transfer resumes where it stopped. The serving half is protocols::device::peer_object.
namespace vh::peer::object {

inline constexpr std::string_view kPrefix = "/peer/object/";

struct Address {
    vh::crypto::id::ObjectUid vault{};
    vh::crypto::id::ObjectUid object{};
    std::string generation{};  // files.encryption_iv form (standard base64)
};

// files.encryption_iv (standard base64) <-> the address's form (unpadded base64url). nullopt for anything that is not
// base64 of some bytes.
[[nodiscard]] std::optional<std::string> generationToUrl(std::string_view standardB64);
[[nodiscard]] std::optional<std::string> generationFromUrl(std::string_view urlB64);

[[nodiscard]] std::string target(const Address& a);
// The address a request target names; nullopt when it is not exactly kPrefix + three segments (no query).
[[nodiscard]] std::optional<Address> parseTarget(std::string_view target);
// The entity tag of a generation: the quoted address form.
[[nodiscard]] std::string etagOf(const std::string& generation);

enum class FetchStatus {
    Complete,     // every byte from the offset to the end went to the sink
    Interrupted,  // the server was reached and the transfer broke off: resume from offset + received
    Refused,      // the server answered and will not serve it (http_status, code): not worth repeating at once
    Unreachable,  // no endpoint answered with the pinned key: the link is down for this purpose
    Cancelled,    // stopped by the caller (or the service stopping)
};

struct FetchOptions {
    // protocols::device::makeClientContext for this server's identity (peer::LinkService::clientTls()).
    std::shared_ptr<boost::asio::ssl::context> tls{};
    uint64_t offset{0};                      // bytes already held: asked for as Range: bytes=<offset>-
    std::optional<uint64_t> expectedSize{};  // the sealed length expected; another answer is refused before the body
    std::chrono::steady_clock::time_point deadline{};   // the whole call
    std::chrono::milliseconds ioTimeout{std::chrono::seconds(30)};  // any one step without progress
    // Connecting to one endpoint, and its TLS handshake, each; unset: ioTimeout. For a caller that somebody waits for.
    std::optional<std::chrono::milliseconds> connectTimeout{};
    // Polled every kCancelSlice; true stops the transfer (the socket is closed).
    std::function<bool()> cancelled{};
};

// How often a transfer looks at its cancellation and deadline while it waits on the network.
inline constexpr std::chrono::milliseconds kCancelSlice{200};

struct FetchResult {
    FetchStatus status{FetchStatus::Unreachable};
    uint64_t received{0};       // bytes this call passed to the sink
    uint64_t total{0};          // the sealed length the server announced (0 before an answer)
    unsigned http_status{0};
    std::string code{};         // the refusal's code (the lane's JSON body), or a client-side one
    std::string error{};        // for logs and status: what failed, never a secret
    std::string address{};      // the endpoint that answered
};

using Sink = std::function<void(std::span<const uint8_t>)>;

// One attempt: tries the row's endpoints in order (last good first) until one completes a TLS 1.3 handshake with the
// pinned key (pinnedKeyOf; an announced next key in use becomes the pin, as the link does), then GETs `what` from
// `options.offset` and streams the body into `sink` in order, at the pace the sink takes it. A sink that throws ends
// the attempt and the exception propagates (the connection is closed first). Never blocks past the deadline by more
// than one kCancelSlice.
[[nodiscard]] FetchResult fetch(const Record& peer, const Address& what, const FetchOptions& options, const Sink& sink);

[[nodiscard]] std::string_view toString(FetchStatus s);

// The other way (design/peers/mirror.md "A change made on the mirror" step 2): PUT on the same address sends one file
// generation's sealed bytes, as they are, to the vault's core, which verifies them and keeps them staged for the
// change that commits them. The facts travel as headers: X-VH-Size (the plaintext size), X-VH-Content-Hash (BLAKE2b
// of the sealed bytes, as files.content_hash holds it) and X-VH-Key-Version. Complete means the core answered 201 (it
// holds them, verified); Refused carries its code; Interrupted and Unreachable are worth repeating later.
struct PutFacts {
    uint64_t plaintext_size{};
    std::string content_hash{};
    uint32_t key_version{};
};

struct PutOptions {
    std::shared_ptr<boost::asio::ssl::context> tls{};
    std::chrono::steady_clock::time_point deadline{};
    std::chrono::milliseconds ioTimeout{std::chrono::seconds(30)};
    std::function<bool()> cancelled{};
};

inline constexpr std::string_view kSizeHeader = "X-VH-Size";
inline constexpr std::string_view kContentHashHeader = "X-VH-Content-Hash";
inline constexpr std::string_view kKeyVersionHeader = "X-VH-Key-Version";

// Sends the file at `sealedPath` (its whole length).
[[nodiscard]] FetchResult put(const Record& peer, const Address& what, const PutFacts& facts, const PutOptions& options,
                              const std::string& sealedPath);

// One request on the same connection mechanics (the endpoints in order, the pinned TLS 1.3 dial, the private
// io_context run in kCancelSlice slices, the deadline and inactivity timeout), with the address, headers and body left
// to the caller: the encrypted mirror's object lane (peer/OpaqueClient.hpp, its HttpTransport) uses it. A request with
// a body announces its length and `Expect: 100-continue`, and sends the body only after the server's 100 Continue: a
// server that answers before it reads the body (a refusal, an object it already holds) is heard instead of being cut
// off mid-body. The answer's header goes to `onHeader` (true: read its body, which goes to `onBody` in order; false
// from onBody stops reading). Complete: the server answered and the body was read (or the sinks stopped); http_status
// is its status. Interrupted, Unreachable and Cancelled as for fetch.
//
// The connection is kept in `kept` between requests (HTTP/1.1 keep-alive) while it is clean: the server's answer did
// not say Connection: close, its body was read to the end, and a request body was sent whole (a server that answered
// before its 100 Continue left the request unfinished, so the connection goes). Anything else closes it, and the next
// request dials again. A kept connection the server has closed meanwhile (its idle limit, its request cap, unlinking)
// shows as a failure before any byte of the answer: such a request is sent once more on a new connection when
// resendable() allows it, and otherwise reported as an interruption, as on a fresh connection.
struct RawRequest {
    std::string method{};   // "GET", "HEAD" or "PUT"
    std::string target{};
    std::vector<std::pair<std::string, std::string>> headers{};
    std::optional<uint64_t> bodyLength{};                   // set: a body of exactly this many bytes
    std::function<std::size_t(std::span<uint8_t>)> body{};  // fills the span from the start; 0 at the end
};
struct RawHeader {
    unsigned status{};
    std::vector<std::pair<std::string, std::string>> fields{};
    std::optional<uint64_t> contentLength{};
    // The first field of that name (case-insensitive); "" when absent.
    [[nodiscard]] std::string get(std::string_view name) const;
};
using HeaderSink = std::function<bool(const RawHeader&)>;
using BodySink = std::function<bool(std::span<const uint8_t>)>;

// One caller's connection to one linked server, kept by exchange() between its requests; closed when this goes away.
// Not shared between threads or callers: the object lane holds one per delivery or recovery, never a pool.
class KeptConnection {
public:
    KeptConnection();
    ~KeptConnection();
    KeptConnection(const KeptConnection&) = delete;
    KeptConnection& operator=(const KeptConnection&) = delete;

    [[nodiscard]] uint64_t connections() const noexcept;   // connections dialed through a pinned TLS handshake
    [[nodiscard]] uint64_t requests() const noexcept;      // requests sent, resent ones included
    [[nodiscard]] uint64_t resent() const noexcept;        // of those, sent again: a kept connection was found closed
    [[nodiscard]] bool open() const noexcept;
    void close() noexcept;

    struct State;   // ObjectClient.cpp

private:
    friend FetchResult exchange(const Record&, const RawRequest&, const FetchOptions&, const HeaderSink&,
                                const BodySink&, KeptConnection&);
    std::unique_ptr<State> state_;
};

// Whether a request whose kept connection turned out closed before any byte of the answer may be sent again on a new
// one: GET and HEAD always; a PUT only while none of its body was sent (it waits for 100 Continue, so the server can't
// have read any of it; the lane's PUTs are idempotent besides: the same object again is already_held, the same
// generation again a replay).
[[nodiscard]] bool resendable(std::string_view method, bool bodyStarted) noexcept;

[[nodiscard]] FetchResult exchange(const Record& peer, const RawRequest& request, const FetchOptions& options,
                                   const HeaderSink& onHeader, const BodySink& onBody, KeptConnection& kept);

}
