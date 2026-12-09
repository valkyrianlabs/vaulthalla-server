#pragma once

#include "db/query/mirror/OpaqueLink.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

// Offering a vault as an opaque copy, the handshake (#554 slice B+C; .claude/context/opaque-mirror.md). A server that
// owns a vault's keys (the core) offers it to a linked server (the host), which will hold it as ciphertext only, as an
// opaque vault (vault/opaque/Store.hpp). No bytes flow yet: an accepted offer leaves an empty opaque vault on the host
// and a `linked` row on both servers.
//
//   core                                              host
//   mirror.opaque.offer: preconditions, row offered
//   peer.opaque.offer ──────────────────────────────▶ checks (boundary, fingerprint pinned, uid, space); row pending,
//     link_uid, vault uid, display name, size,        or declined at once with a reason. The owner node id is the
//     retention, key fingerprint, boundary            peer row's, never the payload's. Never accepted on its own,
//                                                     whatever the keyed mirror's accept-every-vault setting says.
//                                                     A super admin here accepts (vault::opaque::Store::create) or
//   (linked | declined) ◀──────────────────────────── peer.opaque.answer
//   peer.opaque.cancel ◀────────────────────────────▶ peer.opaque.cancel (before acceptance; expiry is a cancel)
//
// Every message goes through mirror/opaque/Wire.hpp (the allowlist and the capture seam). Every step is a row state on
// each side (db::query::mirror::OpaqueLinks, migration 186): the offer service tells the other server what it has not
// been told yet (`notify`), asks again after a restart or a link that was down, and never holds a lock while it waits.
// The wire handlers (protocols/ws/handler/OpaqueMirrors.cpp) only change rows and answer.
//
// Not built here: object and manifest transfer (Publisher.hpp), ending a copy (Teardown.hpp), adoption after a re-pair.
namespace vh::mirror::opaque {

using json = nlohmann::json;
using db::query::mirror::OpaqueLink;

inline constexpr std::chrono::hours kOfferLifetime{24 * 7};      // an offer nobody answered expires
inline constexpr std::chrono::hours kFinishedKept{24 * 30};      // finished rows stay for the record
inline constexpr uint64_t kSpaceMarginFloor = 256ull * 1024 * 1024;  // plus a tenth of the vault's size

// SHA-256 (lower-case hex) of an attestation public key: the key fingerprint an opaque copy records for its owner.
[[nodiscard]] std::string fingerprintOf(std::span<const uint8_t> publicKey);
// This server's: of its current attestation public key (vault::attestation::currentPublicKey).
[[nodiscard]] std::string ownFingerprint();
// Whether `fingerprint` is fingerprintOf one of the attestation keys pinned in `peer`'s row: the check an offer gets on
// the host, and every object lane request (protocols/device/PeerOpaque.hpp) against the vault's recorded fingerprint.
[[nodiscard]] bool isPinnedFingerprint(const vh::peer::Record& peer, std::string_view fingerprint);
// The manifest generations this server asks a copy to keep when an offer names none (vaults.opaque.retained_generations).
[[nodiscard]] uint32_t defaultRetention();

// One lock for the steps that touch a row and a vault together (accept's create against a cancel arriving).
[[nodiscard]] std::mutex& stepMutex();

// ---- the core ----------------------------------------------------------------------------------------------------

// Every precondition, each an ops::Refused with its own code and a sentence a person can act on: not_found
// (ops::NotFound), opaque_not_key_owner (an opaque vault, or a copy held here for another server), vault_pending_deletion,
// vault_unavailable (no uid), opaque_already_held (the vault is mirrored with that server, keyed or opaque, or an offer
// of it to that server is open), legacy_content (gcm0 files or recovery blobs, non-empty plain files: the encrypted
// upstream's precondition), peer_not_linked, peer_link_down, opaque_not_supported (the server's hello does not name
// peer::kFeatureOpaqueCopy).
void checkVault(uint32_t vaultId, const vh::peer::Record& peer);
// The link is live and up, and its hello names opaque copies: peer_not_linked, peer_link_down, opaque_not_supported.
void checkPeer(const vh::peer::Record& peer);
// mirror.opaque.offer once authorized: checks, then the row (offered, to be told). `retention`: 1..1000 or the default.
// Audited opaque.mirror.offer.
[[nodiscard]] OpaqueLink offerVault(uint32_t vaultId, const vh::peer::Record& peer, std::optional<uint32_t> retention,
                                    std::optional<uint32_t> actorId, const std::string& actorName);
// Whether the vault (by uid) has an open opaque offer or link with that server on this side (the keyed mirror's
// start refuses it too).
[[nodiscard]] bool heldOnPeer(const vh::crypto::id::ObjectUid& vaultUid, uint32_t peerId);
// A planned switch or a take over moves the core role: refused while the vault has an open opaque offer or link here
// (Refused opaque_link_exists; removing a copy comes with link teardown).
void refuseIfLinked(uint32_t vaultId, const std::string& what);
// What the core sends (through the wire allowlist).
[[nodiscard]] json offerPayload(const OpaqueLink& link);
// A person here ends an offer before the host accepted it: offered -> cancelled, the host told. A linked copy is
// refused (opaque_copy_held: it is ended with Teardown.hpp's endOnCore). Audited opaque.mirror.cancel.
[[nodiscard]] OpaqueLink cancelOnCore(const OpaqueLink& link, std::optional<uint32_t> actorId,
                                      const std::string& actorName);

// ---- the host ----------------------------------------------------------------------------------------------------

// Whether this server would take the offer now: decline codes opaque_vault_exists, opaque_no_space,
// opaque_fingerprint_mismatch (the stated fingerprint is not of a key pinned for `peer`), peer_not_linked.
[[nodiscard]] std::optional<std::pair<std::string, std::string>> hostRefusal(const OpaqueLink& offer,
                                                                             const vh::peer::Record& peer);
// A super admin here accepts: checked again, then the empty opaque vault (vault::opaque::Store::create, the key owner
// being the peer row's node id and the checked fingerprint), the row linked and the core told. Audited
// opaque.mirror.accept.
[[nodiscard]] OpaqueLink accept(const OpaqueLink& offer, std::optional<uint32_t> actorId, const std::string& actorName);
// Declined (pending -> declined), the core told. Audited opaque.mirror.decline.
[[nodiscard]] OpaqueLink decline(const OpaqueLink& offer, std::optional<uint32_t> actorId, const std::string& actorName);

// ---- the wire (a linked server's session) ------------------------------------------------------------------------

[[nodiscard]] json offerReceived(const vh::peer::Record& from, const json& payload);    // on the host
[[nodiscard]] json answerReceived(const vh::peer::Record& from, const json& payload);   // on the core
[[nodiscard]] json cancelReceived(const vh::peer::Record& from, const json& payload);   // on either

// ---- the service -------------------------------------------------------------------------------------------------

// Tells, asks and retries what the rows say is left (offers, answers, cancels, and Teardown.hpp's ends and removals),
// expires unanswered offers, sweeps finished ones, and ends the open rows of linked servers unlinked meanwhile. Driven by the mirror start service's loop
// (mirror::start::Service::tick) after the link service; tests call tick() directly.
class Offers {
public:
    static constexpr std::chrono::seconds kRetryAfter{5};

    static Offers& instance();
    void tick();
    // Tests: forget the retry times.
    void resetForTesting();

private:
    void step(const OpaqueLink& link);
    std::mutex mutex_;
    std::map<uint32_t, std::chrono::steady_clock::time_point> retryAt_;   // row -> not before
};

}
