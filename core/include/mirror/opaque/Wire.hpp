#pragma once

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The one choke point for every message an opaque copy's link carries (#554; .claude/context/opaque-mirror.md). A
// server that owns a vault's keys (the core) and a linked server that holds the vault as ciphertext only (the host)
// exchange `peer.opaque.*` requests, and only through here: each command has an allowlist of members, each member a
// kind (an id, a number, a short code, the vault's display name, a key fingerprint), and a message is built, checked
// and parsed against it. Nothing else crosses: no file or folder name, path, key, user name or vault description can
// be put in a message, because no member could carry one (the display name is the one free text, by design).
//
// Later slices (objects, manifests, deletions, recovery) add their commands to kCommands and their members to the
// allowlist here, never a payload of their own.
//
// The capture seam (setCaptureForTesting) sees every message as it is sent, and every one that arrives, so a test can
// read exactly what left the server.
namespace vh::mirror::opaque::wire {

using json = nlohmann::json;

inline constexpr std::string_view kOffer = "peer.opaque.offer";     // core -> host: the offer (states its boundary)
inline constexpr std::string_view kAnswer = "peer.opaque.answer";   // host -> core: accepted | declined
inline constexpr std::string_view kCancel = "peer.opaque.cancel";   // either way: an offer ends before it was accepted
// The publisher's instructions (#554 slice E), core -> host, for the opaque vault the link holds (vault_uid); the bytes
// themselves travel on the object lane (peer/OpaqueClient.hpp).
inline constexpr std::string_view kObjects = "peer.opaque.objects";           // list held objects, a page at a time
inline constexpr std::string_view kGenerations = "peer.opaque.generations";   // list the retained generations
inline constexpr std::string_view kDelete = "peer.opaque.delete";             // delete objects by id
inline constexpr std::string_view kRetention = "peer.opaque.retention";       // keep this many generations
// Ending a copy (#554 slice G1; mirror/opaque/Teardown.hpp).
inline constexpr std::string_view kEnd = "peer.opaque.end";           // core -> host: the owner ends it (remove or keep)
inline constexpr std::string_view kRemoved = "peer.opaque.removed";   // host -> core: its operator removed the copy
// Claiming an orphaned copy over the link (#554; mirror/opaque/Orphans.hpp, ClaimToken.hpp).
inline constexpr std::string_view kVerifier = "peer.opaque.verifier";    // core -> host: the copy's claim verifier,
                                                                         // bound to the host's pinned key fingerprint
inline constexpr std::string_view kOrphans = "peer.opaque.orphans";      // claimant -> holder: list its orphaned copies
inline constexpr std::string_view kClaim = "peer.opaque.claim";          // claimant -> holder: present claim tokens
inline constexpr std::string_view kClaimEnd = "peer.opaque.claim.end";   // claimant -> holder: the claim is over
// A kit alone claims (#554, ClaimEnvelope.hpp): the copy's claim envelopes, the one thing released before a proof.
inline constexpr std::string_view kClaimEnvelopes = "peer.opaque.claim.envelopes";   // claimant -> holder
// Keeping the holder as the claimant's copy (#554, Rebind.hpp): the claim's second presentation, and its settlement.
inline constexpr std::string_view kRebind = "peer.opaque.rebind";               // claimant -> holder
inline constexpr std::string_view kRebindState = "peer.opaque.rebind.state";    // claimant -> holder

// What the host holds of an opaque copy, named in every offer (`boundary`) and refused when the host does not know it:
// ciphertext, sizes, hashes, the display name, the owner's node id and key fingerprint; never keys, names or paths.
inline constexpr std::string_view kBoundary = "opaque.v1";

inline constexpr std::size_t kMaxDisplayName = 100;   // vault::opaque::Store::create's bound
inline constexpr uint32_t kMaxRetention = 1000;
// The longest retention in days either side may state for a copy whose link has ended (#554, Retention.hpp): 100 years.
inline constexpr uint32_t kMaxRetainDays = 36500;
// The most entries one list member carries (an object page, the ids of one deletion, the retained generations).
inline constexpr std::size_t kMaxListEntries = 1000;
// The most claim tokens one presentation carries (one per key version the claimant holds; one attempt whatever the count).
inline constexpr std::size_t kMaxClaimTokens = 16;
// The most claim envelopes one message carries (ClaimEnvelope.hpp kMaxEnvelopes: one per recovery recipient), each
// exactly kClaimEnvelopeHexSize lower-case hex digits (a 150-byte KEV1 purpose-3 envelope).
inline constexpr std::size_t kMaxClaimEnvelopes = 16;
inline constexpr std::size_t kClaimEnvelopeHexSize = 300;

// The kinds a member may have.
enum class Kind {
    LinkUid,       // the link's id, a UUID, the same on both servers
    VaultUid,      // 26 base32 symbols (vl::keykit uid)
    DisplayName,   // 1..kMaxDisplayName bytes without control characters
    Fingerprint,   // 64 lower-case hex digits (SHA-256)
    Code,          // 1..48 of [a-z0-9_.]: a decision, a reason, the boundary
    Count,         // an unsigned integer
    Retention,     // 1..kMaxRetention
    Flag,          // a boolean
    ObjectId,      // an opaque object id: 26 base32 symbols (vl::keykit uid)
    Hash,          // 64 lower-case hex digits (BLAKE2b-256 of ciphertext)
    IdList,        // 1..kMaxListEntries ObjectIds
    ObjectList,    // 0..kMaxListEntries of {id: ObjectId, seq: Count, size: Count, hash: Hash, generation?: Count}
    GenerationList,   // 0..kMaxListEntries of {generation: Count, hash: Hash, size: Count, parent_hash?: Hash}
    NodeId,        // a server's node id: 1..64 printable ASCII characters without spaces
    // 0..kMaxListEntries of {copy: Count, display_name: DisplayName, size_bytes: Count, objects: Count,
    // generations: Count, owner_node_id: NodeId, claimable: Flag, kit_claimable?: Flag,
    // holder_key_fingerprint?: Fingerprint, discard_at?: Count}: what a holder shows of its orphaned copies
    // (kit_claimable: it holds claim envelopes too, so a recovery kit alone can claim it; sent only to a server whose
    // hello names peer::kFeatureOpaqueClaimKit; holder_key_fingerprint: the attestation key fingerprint of the holder
    // its verifier is bound to, present exactly when claimable; discard_at: when its retention ends and the holder
    // discards it, epoch seconds, absent while it is held with no deadline; sent only to a server whose hello names
    // peer::kFeatureOpaqueRetention)
    OrphanList,
    TokenList,     // 1..kMaxClaimTokens of Hash-shaped claim tokens (64 lower-case hex digits)
    // 0..kMaxClaimEnvelopes claim envelopes, each kClaimEnvelopeHexSize lower-case hex digits (ClaimEnvelope.hpp)
    ClaimEnvelopeList,
    // 0..kMaxRetainDays: a retention in days for a copy whose link has ended (Retention.hpp). In the owner's ask, 0 is
    // off; in the holder's report, the period it will apply.
    Days,
};

struct Member {
    std::string_view name;
    Kind kind;
    bool required{true};
};

// The allowlist of one command's members, and of its answer's; nullptr for a command that is not an opaque link
// message.
[[nodiscard]] const std::vector<Member>* allowlist(std::string_view command);
[[nodiscard]] const std::vector<Member>* replyAllowlist(std::string_view command);
// Every opaque link command (the router's peer wire set must admit each).
[[nodiscard]] const std::vector<std::string_view>& commands();

// Builds a message: every member must be in the command's allowlist, of its kind, and every required one present.
// std::logic_error otherwise (a programming error: nothing is sent).
[[nodiscard]] json build(std::string_view command, const json& members);
// Checks a message that arrived: ops::Invalid naming the member for one that is not in the allowlist, of the wrong
// kind, or missing. Returns it as it is (every member checked).
[[nodiscard]] const json& parse(std::string_view command, const json& payload);
// Checks an answer's data that came back for `command` against its reply allowlist (ops::Invalid naming the member).
[[nodiscard]] const json& parseReply(std::string_view command, const json& data);
// The answer a handler gives to `command`, built against its reply allowlist (std::logic_error otherwise) and seen by
// the capture seam.
[[nodiscard]] json reply(std::string_view command, const json& members);

// ---- the link (or a test)

struct Transport {
    // A request over the link to a linked server, waiting for its answer frame ({status, data, error}); nullopt when
    // not connected or no answer came.
    std::function<std::optional<json>(uint32_t peerId, const std::string& command, const json& payload,
                                      std::chrono::milliseconds timeout)>
        request;
    // When the link came up (connected now), nullopt while it is down.
    std::function<std::optional<std::time_t>(uint32_t peerId)> upSince;
    // Whether the linked server's peer.hello named this feature (peer::kFeatureOpaqueCopy); false while not connected.
    std::function<bool(uint32_t peerId, std::string_view feature)> supports;
};
// Tests: replaces the link (an empty Transport restores it).
void setTransportForTesting(Transport transport);
[[nodiscard]] Transport transport();

// Sends one message through the transport, checked against the allowlist first (std::logic_error, nothing sent, for
// anything else) and seen by the capture seam.
[[nodiscard]] std::optional<json> request(uint32_t peerId, std::string_view command, const json& payload,
                                          std::chrono::milliseconds timeout);

// ---- the capture seam

enum class Direction { Sent, Received, Replied };
using Capture = std::function<void(Direction, std::string_view command, const json& payload)>;
// Tests: every message sent (request), every one parsed on arrival (parse) and every answer given (reply) is passed to
// `capture` (empty: none).
void setCaptureForTesting(Capture capture);

}
