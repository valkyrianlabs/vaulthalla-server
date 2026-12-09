#pragma once

#include "peer/ObjectClient.hpp"
#include "peer/Peer.hpp"
#include "vault/opaque/Model.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// The encrypted mirror's object lane (#554 slice D; .claude/context/opaque-vaults.md "The object lane"): how
// ciphertext moves between a vault's key-owning core and the linked server that hosts its opaque copy
// (vault/opaque/Store.hpp). It runs on the device listener beside the sealed lane (peer/ObjectClient.hpp), on the same
// pinned TLS 1.3 connections, for a linked server only. Two kinds of address, by permanent numbers only:
//
//   /peer/opaque/<vault uid>/o/<object id>       one object (uid and id: lower-case Crockford base32, 26 symbols)
//   /peer/opaque/<vault uid>/m/<generation>      one encrypted manifest generation (decimal, from 1, no leading 0)
//
// GET (one byte range, resumable with If-Range on the ETag) and HEAD read what the host holds; PUT sends it. The ETag
// is the BLAKE2b-256 of the ciphertext, quoted; an object's answer also carries X-VH-Seq, a generation's
// X-VH-Parent-Hash when it has one. A PUT states its facts in headers (X-VH-Size, X-VH-Content-Hash, and X-VH-Seq for
// an object, X-VH-Parent-Hash for a generation that follows one), with Content-Length the stated size; a generation's
// body starts with the list of objects it introduces, a JSON array of their ids X-VH-Introduces-Length bytes long,
// followed by the manifest's bytes. Nothing else crosses: no file uid, name, path or key.
//
// The host decides who the caller is from the connection's linked server (its `peer` row), never from the request,
// and serves only the vault's recorded key owner; any other caller, an unknown uid and a vault that is not opaque get
// the same 404 not_found. Every answer that is not a success carries {"error", "code"} (statusFor/outcomeFor below:
// the one mapping both halves use). The serving half is protocols::device::peer_opaque.
namespace vh::peer::opaque {

using ObjectId = vh::vault::opaque::ObjectId;

inline constexpr std::string_view kPrefix = "/peer/opaque/";

struct Address {
    enum class Kind { Object, Generation };
    ObjectId vault{};
    Kind kind{Kind::Object};
    ObjectId object{};        // Kind::Object
    uint64_t generation{};    // Kind::Generation (1..INT64_MAX)
};
[[nodiscard]] Address objectAddress(const ObjectId& vault, const ObjectId& object);
[[nodiscard]] Address generationAddress(const ObjectId& vault, uint64_t generation);

[[nodiscard]] std::string target(const Address& a);
// The address a request target names, in its one canonical spelling (no query); nullopt otherwise.
[[nodiscard]] std::optional<Address> parseTarget(std::string_view target);
// The entity tag of bytes with this BLAKE2b-256 hash: the hash, quoted.
[[nodiscard]] std::string etagOf(std::string_view hash);

inline constexpr std::string_view kSizeHeader = "X-VH-Size";
inline constexpr std::string_view kHashHeader = "X-VH-Content-Hash";
inline constexpr std::string_view kSeqHeader = "X-VH-Seq";
inline constexpr std::string_view kParentHashHeader = "X-VH-Parent-Hash";
inline constexpr std::string_view kIntroducesHeader = "X-VH-Introduces-Length";
// The introduced objects' list is read into memory: about a million ids at most.
inline constexpr uint64_t kMaxIntroducesBytes = 32ULL * 1024 * 1024;
// What a busy answer (a dump is running on the host) asks the sender to wait before it tries again.
inline constexpr unsigned kRetryAfterSeconds = 30;

// ---- the status mapping (both halves)

// The lane's own codes; the rest are the store's (vault/opaque/Store.hpp).
inline constexpr std::string_view kNotFound = "not_found";        // not this caller's vault (or none): never more
inline constexpr std::string_view kNotHeld = "opaque_not_held";   // the owner's vault holds no such object/generation
inline constexpr std::string_view kPeerRevoked = "peer_revoked";
inline constexpr std::string_view kInvalid = "invalid";
inline constexpr std::string_view kTooLarge = "too_large";
inline constexpr std::string_view kMethodNotAllowed = "method_not_allowed";
inline constexpr std::string_view kInternal = "internal";

enum class Outcome {
    Stored,               // PUT object: the host holds it now (201)
    AlreadyHeld,          // PUT object: the host held it already, with the same facts (200)
    Committed,            // PUT generation: recorded as the head (201)
    Complete,             // GET/HEAD: answered; for GET every byte from the offset to the end went to the sink
    Conflict,             // the object id is held with other facts: objects never change (409)
    GenerationRefused,    // the generation does not follow the head; `refusal` says why and what the head is (409)
    NotStaged,            // an object the generation introduces is not staged on the host (409)
    Mismatch,             // the bytes are not the stated size or hash (422): nothing was stored
    Busy,                 // the host is dumping the vault; try again after `retry_after` (503)
    NotHeld,              // the vault is the caller's, the object or generation is not held there (404)
    Damaged,              // the host's copy is not the recorded size (500): it sends nothing
    RangeNotSatisfiable,  // the range starts past the end (416)
    Refused,              // anything else the host answered: not the caller's vault (not_found), revoked, invalid
    Interrupted,          // the host was reached and the exchange broke off: resume or retry
    Unreachable,          // no endpoint answered with the pinned key
    Cancelled,
};
[[nodiscard]] std::string_view toString(Outcome o);

struct Mapping {
    std::string_view code;
    unsigned status;
    Outcome outcome;
};
// Every refusal code the lane answers with, its HTTP status and what the client makes of it.
[[nodiscard]] std::span<const Mapping> mappings();
// The status for a refusal code (500 for one not in the table).
[[nodiscard]] unsigned statusFor(std::string_view code);
// What an answer that is not a success means: by code when it has a known one, else by status (416 is
// RangeNotSatisfiable, anything else Refused).
[[nodiscard]] Outcome outcomeFor(unsigned status, std::string_view code);

// ---- the client (the key owner's side)

// One request to the hosting server: the seam between the client's logic and the network. HttpTransport is the real
// one (peer::object::exchange: the linked server's endpoints, its pin); tests give the client a fake.
using Request = vh::peer::object::RawRequest;
using Header = vh::peer::object::RawHeader;
using Exchange = vh::peer::object::FetchResult;
class Transport {
public:
    virtual ~Transport() = default;
    // As peer::object::exchange: the body (if any) is pulled only once the host asks for it.
    virtual Exchange exchange(const Request& request, const vh::peer::object::HeaderSink& onHeader,
                              const vh::peer::object::BodySink& onBody) = 0;
};

// Its requests share one connection while it stays clean (peer::object::exchange's KeptConnection: HTTP/1.1
// keep-alive, a kept connection the host closed meanwhile dialed again once for a request that is safe to resend); the
// connection closes with this object. One caller at a time.
class HttpTransport final : public Transport {
public:
    // `options`: tls (LinkService::clientTls()), deadline, ioTimeout, cancelled; the rest is unused. `perRequest`, when
    // set, gives each request its own deadline (now + perRequest) in place of options.deadline. The caller holds a
    // peer::Transfers slot for the transfer, as for the sealed lane.
    HttpTransport(Record peer, vh::peer::object::FetchOptions options,
                  std::optional<std::chrono::steady_clock::duration> perRequest = std::nullopt);
    Exchange exchange(const Request& request, const vh::peer::object::HeaderSink& onHeader,
                      const vh::peer::object::BodySink& onBody) override;
    [[nodiscard]] const vh::peer::object::KeptConnection& connection() const noexcept { return kept_; }

private:
    Record peer_;
    vh::peer::object::FetchOptions options_;
    std::optional<std::chrono::steady_clock::duration> perRequest_;
    vh::peer::object::KeptConnection kept_;
};

// Why a generation was refused (GenerationRefused), as the host says it.
struct GenerationRefusal {
    std::string reason{};                    // replay | conflict | out_of_order | stale
    std::optional<uint64_t> head{};          // the host's head, re-read and retry from there
    std::optional<std::string> head_hash{};
};

struct Result {
    Outcome outcome{Outcome::Unreachable};
    unsigned http_status{0};
    std::string code{};       // the refusal's code (or a client-side one)
    std::string error{};      // for logs: never a secret
    std::string address{};    // the endpoint that answered
    std::optional<GenerationRefusal> refusal{};
    std::optional<std::chrono::seconds> retry_after{};
    // GET / HEAD
    uint64_t received{0};     // bytes this call passed to the sink
    uint64_t total{0};        // the whole object's or generation's size
    std::string hash{};       // its BLAKE2b-256 (the ETag)
    std::optional<uint64_t> seq{};
    std::optional<std::string> parent_hash{};
    // PUT generation: the generation as recorded
    std::optional<uint64_t> generation{};
};

// Pulls the bytes to send: fills the span from the start, returns how many (0 only at the end).
using Source = std::function<std::size_t(std::span<uint8_t>)>;
using Sink = std::function<void(std::span<const uint8_t>)>;

struct ObjectFacts {
    ObjectId id{};
    uint64_t seq{};
    uint64_t size{};
    std::string hash{};
};
// Stored, AlreadyHeld (no byte sent), or a refusal / transport outcome.
[[nodiscard]] Result putObject(Transport& transport, const ObjectId& vault, const ObjectFacts& facts,
                               const Source& source);

struct GenerationFacts {
    uint64_t generation{};
    std::optional<std::string> parent_hash{};
    uint64_t size{};
    std::string hash{};
    std::vector<ObjectId> introduces{};
};
// Committed (Result::generation), or a refusal (GenerationRefused with Result::refusal) / transport outcome.
[[nodiscard]] Result putGeneration(Transport& transport, const ObjectId& vault, const GenerationFacts& facts,
                                   const Source& source);

// The facts of what the host holds at `what` (Complete: total, hash, seq or parent_hash), or a refusal.
[[nodiscard]] Result head(Transport& transport, const Address& what);

struct GetOptions {
    uint64_t offset{0};                      // bytes already held: Range from here, If-Range on `expected_hash`
    std::optional<std::string> expected_hash{};   // required to resume; another answer is refused before the body
    std::optional<uint64_t> expected_size{};
};
// The bytes from `offset` to the end into `sink`, in order. Interrupted keeps what arrived (received): call again with
// offset + received and the hash this answer gave. An offset at the expected size is Complete without asking.
[[nodiscard]] Result get(Transport& transport, const Address& what, const GetOptions& options, const Sink& sink);

}
