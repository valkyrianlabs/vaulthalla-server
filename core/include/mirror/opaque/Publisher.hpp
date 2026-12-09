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

inline constexpr std::string_view kHostBusy = "host_busy";                  // behind: until not_before
inline constexpr std::string_view kLinkDown = "peer_link_down";             // behind
inline constexpr std::string_view kHostUnreachable = "host_unreachable";    // behind
inline constexpr std::string_view kContentChanged = "content_changed";      // behind: the head is never sent incomplete
inline constexpr std::string_view kNothingPublished = "nothing_published";  // never: the chain has no generation
inline constexpr std::string_view kNotLinked = "opaque_not_linked";         // failed: not an accepted copy
inline constexpr std::string_view kHostDiverged = "host_chain_diverged";    // failed: the host's head is not ours
inline constexpr std::string_view kGenerationRefused = "generation_refused";  // failed: refused after a re-read
inline constexpr std::string_view kObjectConflict = "object_conflict";      // failed: an id held with other facts
inline constexpr std::string_view kHostRefused = "host_refused";            // failed: anything else the host refused
inline constexpr std::string_view kPublishError = "publish_error";          // failed: this server could not publish

// The object lane to a linked server (tests: a transport that calls the host's handlers in process).
using LaneFactory = std::function<std::unique_ptr<vh::peer::opaque::Transport>(const vh::peer::Record&)>;
void setLaneForTesting(LaneFactory factory);
// The most objects one generation introduces (0 restores the lane's bound).
void setIntroducesLimitForTesting(std::size_t limit);
[[nodiscard]] std::size_t introducesLimit();

struct Report {
    db::query::mirror::LinkPublish state{};
    bool chain_published{false};   // the chain took a new generation in this call
    uint64_t generations_sent{};
    uint64_t objects_sent{}, bytes_sent{};
    uint64_t objects_deleted{};
};

// "Sync now": the vault's chain takes a new generation when the vault changed, then the link is brought to its head.
// Never throws for what the host or the link does: the outcome is the report's state (and the row's). `now` is the
// clock busy hosts are judged by.
Report publish(const OpaqueLink& link, std::time_t now);
// The link brought to the chain's head, with no new generation.
Report deliver(const OpaqueLink& link, std::time_t now);

// publish() on a transfer thread of the link service (peer::Transfers::spawn, joined at shutdown), the row marked
// publishing first; true when it was spawned. False (and nothing done) without a link service, while it is stopping,
// or in a test that asked for inline runs: the caller then runs publish() itself.
bool publishInBackground(const OpaqueLink& link);
void setInlineForTesting(bool inlineOnly);

// The status of a core link: {state, reason, detail, generation, chain_generation, published_at, objects_sent,
// bytes_sent, objects_held, bytes_held, retention, incomplete_through, not_before, history} (`history`:
// "not_included", always). `incomplete_through`: the newest generation the copy holds that names objects it was not
// sent (a copy that caught up gets intermediate generations whose overwritten content this server no longer had; a file
// that changed while it was read is left for the next generation); generations after it are whole. Null when every
// generation the copy retains was sent whole.
[[nodiscard]] nlohmann::json statusJson(const OpaqueLink& link);
// The same from what was read (DB-free).
[[nodiscard]] nlohmann::json statusJson(const OpaqueLink& link, const db::query::mirror::LinkPublish& state,
                                        const db::query::mirror::OpaqueLinkPublish::Held& held,
                                        const std::optional<uint64_t>& chainHead);

}
