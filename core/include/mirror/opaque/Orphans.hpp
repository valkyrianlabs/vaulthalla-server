#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Orphaned opaque copies and claiming them over the link (#554; .claude/context/opaque-mirror.md "Orphaned copies and
// claiming over the link", design/encryption/03-metadata-recovery.md §5.9). Product owner's decisions, 2026-12-09:
//
//   - An orphan is a copy this server holds whose link has ended: the opaque vault is closed, no host row of it is
//     linked or pending, and nobody is claiming it (in place, or over the link). Nothing of its ciphertext leaves this
//     server to anyone who has not proven the vault's key.
//   - A linked server this server already lets share vaults with it may SEE the orphans: the keyed mirror's per-link
//     setting `peer.accept_vaults` (`vh mirror accept-all <server> on`, super admins here, default off; migration 163),
//     the only pair-level setting in which this server states that a linked server may share vaults with it. No new
//     permission. It sees the display name, sizes, counts, the former owner's node id and whether a claim can be
//     verified; nothing else (no uid, no hash, no key fingerprint).
//   - The same server may CLAIM one: it presents claim tokens (ClaimToken.hpp) derived from the vault's key; this server
//     compares their hashes with the copy's verifier in constant time, bounded by a small budget of wrong attempts per
//     copy and per linked server with a cool-down (in memory, injected clock), and only then serves that copy's
//     generations and objects to that server, read-only, for the claim (the `peer.opaque.objects|generations`
//     commands and the object lane's GET/HEAD; never a write, a deletion or a retention change). A copy with no
//     verifier (published before migration 192) is refused (kUnverifiable) naming the two routes left: a super admin
//     here claims it in place (`vh vault recover --from-held`) or dumps it (`vh vault opaque dump`).
//   - A recovery kit alone claims too (product owner, 2026-12-10): the key owner leaves the claim token wrapped to the
//     vault's recovery recipients with the copy (ClaimEnvelope.hpp, migration 193), and this server hands those
//     envelopes, and nothing else, to a server allowed to see the orphan, before any proof
//     (`peer.opaque.claim.envelopes`; at most 16 of 150 bytes, audited with ids and a count). The listing says only
//     whether a copy has them (kit_claimable). The claimant opens the one addressed to its seed and presents the token.
//   - The copy itself stays an orphan, unchanged: claiming over the link restores the vault on the claimant and leaves
//     this server's copy to its own operator (remove it, keep it).
//
// Refusals and grants are audited with ids only (the copy's vault id, the linked server's id, a reason code); a token
// or a verifier is never logged, audited or shown.
namespace vh::mirror::opaque::orphans {

using json = nlohmann::json;

// The typed refusals (ops::Refused codes).
inline constexpr std::string_view kNotShared = "opaque_orphans_not_shared";      // accept_vaults is off for the caller
inline constexpr std::string_view kUnverifiable = "opaque_claim_unverifiable";   // the copy holds no verifier
inline constexpr std::string_view kRefused = "opaque_claim_refused";             // no token matched
inline constexpr std::string_view kCoolingDown = "opaque_claim_cooling_down";    // too many wrong attempts lately
inline constexpr std::string_view kBeingClaimed = "opaque_copy_being_claimed";   // another claim holds the copy
inline constexpr std::string_view kKeyMissing = "opaque_claim_key_missing";      // (claimant) no key to derive from
inline constexpr std::string_view kClaimEnded = "opaque_claim_ended";            // (claimant) the claim expired there
// The claim's proof is bound to the holder's attestation key (ClaimToken.hpp):
inline constexpr std::string_view kKeyStale = "opaque_claim_key_stale";        // (holder) a verifier bound to a key
                                                                               // not its current one: the owner's pin
inline constexpr std::string_view kKeyUnpinned = "opaque_claim_key_unpinned";  // (claimant) bound to a key it has not
                                                                               // pinned for that holder

// The bounds of a claim (fixed; tests may narrow them).
struct Limits {
    uint32_t per_copy{5};                       // wrong presentations of one copy within the window ...
    uint32_t per_peer{10};                      // ... or by one linked server, over every copy
    std::chrono::seconds window{3600};          // counted within this long from the first of them
    std::chrono::seconds cool_down{900};        // then refused without comparing for this long
    std::chrono::seconds idle{600};             // a granted claim unused this long ends
};

struct Orphan {
    uint32_t copy{};                 // the opaque vault's number on the holding server
    std::string display_name{};
    uint64_t size_bytes{};           // objects and manifest generations, as stored
    uint64_t objects{};
    uint64_t generations{};
    std::string owner_node_id{};     // the former key owner's node id
    bool claimable{false};           // a claim verifier is held: it can be claimed over the link
    bool kit_claimable{false};       // claim envelopes are held too: a recovery kit alone can claim it
    // When its retention ends and the holder discards it (#554, Retention.hpp); nullopt: held with no deadline (or a
    // holder that does not say: its hello lacks peer::kFeatureOpaqueRetention).
    std::optional<std::time_t> discard_at{};
    // The holder's attestation key fingerprint its verifier and envelopes are bound to (when claimable). Stated on the
    // wire only (peer.opaque.orphans), never in toJson: the claimant uses it only when it pinned that key for the holder.
    std::optional<std::string> holder_key_fingerprint{};
};

// ---- the holding server

// Whether `peer` may see and claim this server's orphans (its row's accept_vaults, and not revoked).
[[nodiscard]] bool mayShare(const vh::peer::Record& peer);
// Every orphan here, by copy number.
[[nodiscard]] std::vector<Orphan> list();
// Whether opaque vault `copy` is an orphan here (closed, its link over, not being claimed).
[[nodiscard]] bool isOrphan(uint32_t copy);
// For the retention sweeper (Retention.hpp): runs `discard` only while `copy` is an orphan, holding the claims' lock
// so no claim over the link is granted meanwhile (a claim already granted keeps it). Whether it ran.
bool discardIfOrphan(uint32_t copy, const std::function<void()>& discard);

// The wire (a linked server's session; every message through Wire.hpp's allowlist).
[[nodiscard]] json orphansReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json claimReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json claimEndReceived(const vh::peer::Record& from, const json& payload);
// The copy's claim envelopes (empty when it holds none), for a server that may see it; the same not_found as a claim
// for a number that is no orphan here. Released before any proof: audited opaque.claim.envelopes with ids and a count.
[[nodiscard]] json claimEnvelopesReceived(const vh::peer::Record& from, const json& payload);

// The opaque vault a granted, live claim of `peerId` reads (by the vault uid it addresses), refreshing its idle time;
// nullopt otherwise. Called by the read paths only (Hosted.cpp's objects and generations, the object lane's GET/HEAD).
[[nodiscard]] std::optional<uint32_t> claimReader(uint32_t peerId, const vh::crypto::id::ObjectUid& vaultUid);
// Whether a granted, live claim over the link holds opaque vault `copy`.
[[nodiscard]] bool claimedOverTheLink(uint32_t copy);
// For the re-bind (Rebind.hpp): the copy a live claim `claim` of `peerId` holds (refreshing it), nullopt otherwise;
// a presentation of `tokens` for `copy` checked as a claim's (the budgets, the cool-down, the verifier compared in
// constant time; audited and charged as a claim's refusal), throwing ops::Refused (kCoolingDown, kUnverifiable,
// kRefused); and the claim ended there without an answer to anyone (the copy is the claimant's now).
[[nodiscard]] std::optional<uint32_t> claimedCopy(uint32_t peerId, const std::string& claim);
void verifyPresentation(const vh::peer::Record& from, uint32_t copy, const json& tokens);
void endClaim(const std::string& claim);

// Tests.
void setClockForTesting(std::function<std::time_t()> clock);   // empty: the wall clock
void setLimitsForTesting(const Limits& limits);
void resetForTesting();                                         // every claim and budget forgotten, limits restored
[[nodiscard]] Limits limits();

// ---- the claimant

// The orphans `holder` shows this server (`peer.opaque.orphans`). ops::Refused: kNotShared (relayed), peer_link_down,
// opaque_not_supported (its hello lacks peer::kFeatureOpaqueClaim), host_unreachable.
[[nodiscard]] std::vector<Orphan> listOn(const vh::peer::Record& holder);
[[nodiscard]] json toJson(const Orphan& orphan);

// One request to the holder through the wire's choke point, its answer checked against the reply allowlist. Refusals
// as listOn's, the holder's own codes relayed (kRefused, kCoolingDown, kUnverifiable, kBeingClaimed, kNotShared),
// ops::NotFound for its not_found.
[[nodiscard]] json request(const vh::peer::Record& holder, std::string_view command, const json& payload);

struct Granted {
    std::string claim{};                       // the claim's uid there
    vh::crypto::id::ObjectUid vault_uid{};     // the copy's vault uid, as the holder states it
    uint64_t idle_seconds{};
};
// Presents `tokens` (hex, 1..wire::kMaxClaimTokens) for copy `copy` on `holder` (`peer.opaque.claim`).
[[nodiscard]] Granted claimOn(const vh::peer::Record& holder, uint32_t copy, const std::vector<std::string>& tokens);
// The fingerprint copy `copy`'s claim proof is bound to on `holder`, as the holder states it in its orphan listing,
// when it is of an attestation key this server pinned for that holder (Offer.hpp isPinnedFingerprint); the raw bytes a
// token is derived and an envelope opened with. ops::NotFound for no such orphan there; ops::Refused kUnverifiable
// (no verifier held), kKeyUnpinned (a key this server has not pinned for it: nothing is presented), and listOn's.
[[nodiscard]] claim::Fingerprint boundFingerprintOn(const vh::peer::Record& holder, uint32_t copy);
// Ends a claim there (`peer.opaque.claim.end`); never throws (an unreachable holder lets it expire).
void endClaimOn(const vh::peer::Record& holder, const std::string& claim) noexcept;
// The claim envelopes copy `copy` on `holder` holds (`peer.opaque.claim.envelopes`), as bytes; empty when it holds
// none. ops::Refused(opaque_not_supported) when its hello lacks peer::kFeatureOpaqueClaimKit; the rest as request().
[[nodiscard]] std::vector<std::vector<uint8_t>> envelopesOn(const vh::peer::Record& holder, uint32_t copy);

}
