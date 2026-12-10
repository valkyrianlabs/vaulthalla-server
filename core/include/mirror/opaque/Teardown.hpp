#pragma once

#include "db/query/mirror/OpaqueLink.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Ending and removing an opaque copy (#554 slice G1; .claude/context/opaque-mirror.md "Ending a copy"). The offer
// handshake (Offer.hpp) starts a copy; this ends one, at either end, whatever state its publishing is in.
//
//   core (key owner)                                  host (holds the ciphertext)
//   end <link> --remove-copy | --keep-copy:
//   linked -> ending (the choice recorded, told),
//   publishing stops at once
//   peer.opaque.end ─────────────────────────────────▶ remove: the opaque vault goes (rows, objects, generations,
//     link_uid, vault_uid, remove_copy                 staged objects, its directory): row removed.
//                                                      keep: the opaque vault is closed (no instruction, no lane read
//                                                      for anyone), row ended, kept for the operator.
//   ending -> ended {copy: removed|kept|missing} ◀──── {state, copy}; no such copy here answers not_found: missing
//                                                      (#554 retention, Retention.hpp: remove is kept instead when
//                                                      this server keeps that server's removed copies; a kept copy's
//                                                      answer reports its discard date or that it is held)
//
//                                                      remove <link> (the operator, whatever the state):
//   linked|ending -> ended (host_removed)  ◀────────── peer.opaque.removed {link_uid, vault_uid}, only when the row
//   publishing stops, a health finding                was linked and the owner is still a linked server
//
// Unlinking the pair (either end): core rows end (unlinked; an `ending` one unlinked_before_told: its host was never
// told and keeps the ciphertext until its operator removes it), host copies are closed and kept (ended, unlinked).
// Nothing is deleted implicitly. A cancel that crossed an acceptance: the core answers the host's "accepted" with
// kOfferWithdrawn and the host removes the empty copy it just created (or, holding anything, closes and keeps it).
//
// Every step is a row state; the offer service (Offers in Offer.hpp, driven by mirror::start::Service::tick) tells
// the other server what `notify` says and retries while it can't. The wire handlers check their caller exactly as the
// other peer.opaque.* handlers do: the authenticated peer row's node id is the copy's key owner and the recorded key
// fingerprint is of a key pinned in that row; anything else is not_found.
namespace vh::mirror::opaque {

using json = nlohmann::json;
using db::query::mirror::OpaqueLink;

// Reasons a row ends with (opaque_link.reason).
inline constexpr std::string_view kEndedByOwner = "ended_by_owner";          // core and host: the owner ended it
inline constexpr std::string_view kHostRemoved = "host_removed";             // core: its host's operator removed it
inline constexpr std::string_view kRemovedByHost = "removed_by_host";        // host: this server's operator removed it
inline constexpr std::string_view kUnlinked = "unlinked";                    // either: the servers were unlinked
inline constexpr std::string_view kUnlinkedBeforeTold = "unlinked_before_told";   // core: ending, never told
inline constexpr std::string_view kVaultDeleted = "vault_deleted";           // core: the vault's purge ended it
inline constexpr std::string_view kCancelCrossedAccept = "cancel_crossed_accept";  // host: the core had withdrawn it
// The core's typed refusal of a host's "accepted" for an offer it cancelled meanwhile (or does not have).
inline constexpr std::string_view kOfferWithdrawn = "opaque_offer_withdrawn";

// What became of the host's ciphertext (opaque_link.copy_outcome).
inline constexpr std::string_view kCopyRemoved = "removed";
inline constexpr std::string_view kCopyKept = "kept";
inline constexpr std::string_view kCopyMissing = "missing";

// ---- the core ----------------------------------------------------------------------------------------------------

// The owner ends a copy: linked -> ending, `removeCopy` recorded, the host told by the offer service. Publishing stops
// at once (Publisher.hpp noteEnded; its record goes with the row change), and when it was the vault's last linked copy
// its opaque chain goes too (chain::forget). Works whatever the publish state (current, behind, failed for any reason,
// a rolled-back or diverged host included) and with the vault gone (a copy kept by its deletion). Repeating it
// answers the row as it is when the same choice was made (or none could be: host_removed, unlinked); another choice
// is refused opaque_copy_ending / opaque_copy_ended. An offer not accepted yet: opaque_offer_open (cancel it).
// Audited opaque.mirror.end.
[[nodiscard]] OpaqueLink endOnCore(const OpaqueLink& link, bool removeCopy, std::optional<uint32_t> actorId,
                                   const std::string& actorName, std::string_view reason = kEndedByOwner);
// What the core sends for an `ending` row.
[[nodiscard]] json endPayload(const OpaqueLink& link);
// The host answered the end (`copy`: removed | kept | missing): ending -> ended, with what it reported it does with a
// copy it kept (Retention.hpp: its discard date, or held), when it reported anything. Audited opaque.mirror.ended.
void endTold(const OpaqueLink& link, const std::string& copy,
             const std::optional<db::query::mirror::HolderReport>& report = std::nullopt);

// ---- the host ----------------------------------------------------------------------------------------------------

// The operator removes a copy this server holds (linked, ended and kept, or orphaned by an unlink): the opaque vault
// and everything of it go, the row is removed; the owner is told (peer.opaque.removed) when the row was linked and it
// is still a linked server. Never waits for the owner. Repeating it answers the removed row. A pending offer:
// opaque_offer_open (decline it); a row that holds no copy: opaque_copy_not_held; a dump running: opaque_vault_busy.
// Audited opaque.mirror.remove.
[[nodiscard]] OpaqueLink removeOnHost(const OpaqueLink& link, std::optional<uint32_t> actorId,
                                      const std::string& actorName);
// The core refused this server's acceptance (kOfferWithdrawn): the copy just created goes when it holds no generation
// and no object (row cancelled, cancel_crossed_accept); holding anything, it is closed and kept (row ended).
void withdrawnOnHost(const OpaqueLink& link);

// ---- either end --------------------------------------------------------------------------------------------------

// The other server was unlinked: an open row ends here (the offer service, for every open row of an unlinked server).
// offered/pending: cancelled; core linked: ended (unlinked), publishing stops; core ending: ended
// (unlinked_before_told); host linked: the copy closed and kept, ended (unlinked).
void endUnlinked(const OpaqueLink& link);

// ---- the wire (a linked server's session) ------------------------------------------------------------------------

[[nodiscard]] json endReceived(const vh::peer::Record& from, const json& payload);       // on the host
[[nodiscard]] json removedReceived(const vh::peer::Record& from, const json& payload);   // on the core

// ---- deleting a vault that has copies (the core; ops::vaults::remove, vault::retention) --------------------------

enum class CopyFate { Remove, Keep };
// "remove" | "keep"; nullopt for none; ops::Invalid for anything else.
[[nodiscard]] std::optional<CopyFate> copyFateFrom(const std::optional<std::string>& text);
// The vault's offered and linked copies (what its deletion decides about).
[[nodiscard]] std::vector<OpaqueLink> copiesOf(uint32_t vaultId);
// Refused opaque_copy_choice_required, naming the links, when the vault has copies and no choice was made.
void requireCopyChoice(uint32_t vaultId, const std::optional<CopyFate>& choice);
// Recorded with the deletion (opaque_link.purge_copy), never acted on now; publishing pauses while it is pending.
void recordPurgeChoice(uint32_t vaultId, CopyFate fate);
// The purge is about to remove the vault: each linked copy ends with remove_copy (Remove) or stays linked, recoverable
// through vh vault recover --from-copy (Keep, also when nothing was recorded); an offer not accepted is cancelled.
void endForPurge(uint32_t vaultId);
// A pending deletion was restored: the choice is cleared and publishing resumes.
void restored(uint32_t vaultId);

}
