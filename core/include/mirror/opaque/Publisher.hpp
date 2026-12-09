#pragma once

#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "peer/OpaqueClient.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The opaque publisher (#554 slice E; .claude/context/opaque-mirror.md "The publisher"): brings one opaque link (the
// core's row of an accepted copy) to the vault's opaque chain (Chain.hpp). For each generation the host lacks, oldest
// first, it sends the objects that generation names and the host does not hold (content generations from the vault's
// backing files exactly as they are at rest, segments and KEV1 envelopes as the chain keeps them) over the object lane
// (peer/OpaqueClient.hpp), then the generation's root. Instructions travel on the link through mirror/opaque/Wire.hpp:
// list what the host holds (once per link, and after a refusal), set retention when the owner's number changed, and
// delete the objects no generation the host still retains names. Only ids, sizes, hashes, sequence numbers, generation
// numbers and the ciphertext leave this server.
//
// A host that has no head takes the chain's head as its first generation; one that is behind gets every generation in
// between, in order. A generation introduces at most the lane's list bound of objects (kMaxIntroducesBytes); the rest
// stay staged on the host and are introduced by the next generations. A busy host (a dump) is left until its
// Retry-After: publish() returns at once until then, it never waits or spins.
//
// Replay detection (slice F, Replay.hpp): every delivery first compares the host's head and retained chain with what
// this server recorded as committed there (head generation and hash) and with the generations it keeps; a copy that
// rolled back or diverged stops it, failed with kHostRolledBack or kHostDiverged, and nothing is sent, deleted or
// re-recorded on either side; a person must act (never retried). check() does the same alone, run by the publisher
// service (PublishService.hpp) for a linked server's copies when its link comes up.
//
// No version or snapshot history is sent: the chain describes the vault's current files only. The chain's head is
// committed only when the copy holds everything it names (else behind, content_changed). An intermediate generation of
// a catch-up that names content this server no longer holds is committed without it, recorded
// (LinkPublish::incomplete_through) and never shown as restorable in full.
namespace vh::mirror::opaque::publisher {

using db::query::mirror::OpaqueLink;

// The state the status shows, and the reasons it gives.
inline constexpr std::string_view kNever = "never";
inline constexpr std::string_view kPublishing = "publishing";
inline constexpr std::string_view kCurrent = "current";
inline constexpr std::string_view kBehind = "behind";
inline constexpr std::string_view kFailed = "failed";

// behind: retried by the publisher service (PublishService.hpp) with backoff; failed: needs a person, never retried on
// its own (a manual sync retries it). retried() is the one list.
inline constexpr std::string_view kHostBusy = "host_busy";                  // behind: until not_before
inline constexpr std::string_view kLinkDown = "peer_link_down";             // behind
inline constexpr std::string_view kHostUnreachable = "host_unreachable";    // behind
inline constexpr std::string_view kContentChanged = "content_changed";      // behind: the head is never sent incomplete
inline constexpr std::string_view kGenerationRefused = "generation_refused";  // behind: refused again after a re-read
inline constexpr std::string_view kPublishError = "publish_error";          // behind: this server could not publish
inline constexpr std::string_view kNothingPublished = "nothing_published";  // never: the chain has no generation
inline constexpr std::string_view kNotLinked = "opaque_not_linked";         // failed: not an accepted copy
inline constexpr std::string_view kPeerRevoked = "peer_revoked";            // failed: the link was revoked (either end)
inline constexpr std::string_view kCopyMissing = "host_copy_missing";       // failed: the host holds no copy for us
inline constexpr std::string_view kHostDiverged = "host_chain_diverged";    // failed: the host's head is not ours
inline constexpr std::string_view kHostRolledBack = "host_chain_rolled_back";  // failed: older than what was committed
inline constexpr std::string_view kObjectConflict = "object_conflict";      // failed: an id held with other facts
inline constexpr std::string_view kHostRefused = "host_refused";            // failed: anything else the host refused

// Whether a stop with this reason is retried (state behind) rather than left for a person (state failed). The chain's
// opaque_keys_unavailable (no engine or keys loaded yet) is retried; its other refusals are not.
[[nodiscard]] bool retried(std::string_view reason);

// The object lane to a linked server (tests: a transport that calls the host's handlers in process).
using LaneFactory = std::function<std::unique_ptr<vh::peer::opaque::Transport>(const vh::peer::Record&)>;
void setLaneForTesting(LaneFactory factory);
// The object lane to a linked server as the publisher uses it (the test factory's, else the link's pinned TLS, each
// request its own deadline, all of them on one kept connection while the host keeps it, closed with the lane); a
// recovery over the link reads through it too. Hold one for the whole delivery or recovery. The caller holds a transfer
// slot for the real one (laneOverridden() false).
[[nodiscard]] std::unique_ptr<vh::peer::opaque::Transport> laneTo(const vh::peer::Record& peer);
[[nodiscard]] bool laneOverridden();
// The most objects one generation introduces (0 restores the lane's bound).
void setIntroducesLimitForTesting(std::size_t limit);
[[nodiscard]] std::size_t introducesLimit();

struct Report {
    db::query::mirror::LinkPublish state{};
    bool chain_published{false};   // the chain took a new generation in this call
    uint64_t generations_sent{};
    uint64_t objects_sent{}, bytes_sent{};
    uint64_t objects_deleted{};
    std::optional<uint64_t> chain_head{};   // the vault's chain head when the delivery ended
};

// "Sync now": the vault's chain takes a new generation when the vault changed, then the link is brought to its head.
// Never throws for what the host or the link does: the outcome is the report's state (and the row's). `now` is the
// clock busy hosts are judged by (and behind_since is stamped with).
Report publish(const OpaqueLink& link, std::time_t now);
// The link brought to the chain's head, with no new generation.
Report deliver(const OpaqueLink& link, std::time_t now);

struct ChainReport {
    std::optional<uint64_t> head{};      // the chain's head after the call
    bool fresh{false};                   // a new generation was committed
    std::optional<std::string> refused{};  // the reason it could not be published (recorded on the links given)
};
// The vault's chain takes a new generation when the vault changed (chain::publish). A refusal (chain.hpp's codes, or
// publish_error) is recorded on each of `links` that is not being delivered right now, as its publish state.
ChainReport publishChain(uint32_t vaultId, const std::vector<OpaqueLink>& links, std::time_t now);
// The row marked publishing (behind_since stamped when it was current): a manual sync the service has taken.
void markPublishing(uint32_t linkId, std::time_t now);

// Replay detection alone (no byte sent): the host's chain against the record. A contradiction leaves the link failed
// with kHostRolledBack or kHostDiverged; otherwise the row is left as it was. Never throws for what the host does. The
// publisher service runs it for a linked server's copies when its link comes up, before any of them is delivered.
Report check(const OpaqueLink& link, std::time_t now);

// A link ended (#554 slice G1; Teardown.hpp): a delivery of it under way in this process sends nothing more (it stops
// before its next instruction or object, failed opaque_not_linked); its record is not written either
// (OpaqueLinkPublish writes only while the row is linked). By link uid (random, never reused), so the set only grows.
void noteEnded(const std::string& linkUid);
[[nodiscard]] bool isEnded(const std::string& linkUid);

// publish() on a transfer thread of the link service (peer::Transfers::spawn, joined at shutdown), the row marked
// publishing first; true when it was spawned. False (and nothing done) without a link service, while it is stopping,
// or in a test that asked for inline runs: the caller then runs publish() itself.
bool publishInBackground(const OpaqueLink& link);
void setInlineForTesting(bool inlineOnly);

// The status of a core link: {state, reason, detail, generation, chain_generation, published_at, objects_sent,
// bytes_sent, objects_held, bytes_held, retention, incomplete_through, not_before, next_attempt_at, attempts,
// behind_since, history} (`history`: "not_included", always; next_attempt_at: when the publisher service tries again,
// null when nothing is scheduled or the state needs a person). `incomplete_through`: the newest generation the copy holds that names objects it was not
// sent (a copy that caught up gets intermediate generations whose overwritten content this server no longer had; a file
// that changed while it was read is left for the next generation); generations after it are whole. Null when every
// generation the copy retains was sent whole.
[[nodiscard]] nlohmann::json statusJson(const OpaqueLink& link);
// The same from what was read (DB-free).
[[nodiscard]] nlohmann::json statusJson(const OpaqueLink& link, const db::query::mirror::LinkPublish& state,
                                        const db::query::mirror::OpaqueLinkPublish::Held& held,
                                        const std::optional<uint64_t>& chainHead);

}
