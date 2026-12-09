#pragma once

#include "peer/Peer.hpp"

#include <nlohmann/json.hpp>

// The hosting server's side of the opaque publisher's instructions (#554 slice E; .claude/context/opaque-mirror.md):
// peer.opaque.objects, .generations, .delete and .retention arrive on a linked server's session, each checked against
// mirror/opaque/Wire.hpp's allowlist, and are carried out by the opaque vault's store (vault/opaque/Store.hpp) as the
// key owner's instructions. The caller is the authenticated peer row, never the payload: unless the vault's recorded
// key owner is that row's node id and its recorded fingerprint is of an attestation key pinned in that row (the object
// lane's check, protocols/device/PeerOpaque.hpp), the answer is not_found, the same for an unknown uid and a vault that
// is not opaque. Store refusals cross as their code with a fixed sentence (their messages name local vault ids).
namespace vh::mirror::opaque {

using json = nlohmann::json;

[[nodiscard]] json objectsReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json generationsReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json deleteReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json retentionReceived(const vh::peer::Record& from, const json& payload);
// The owner's claim verifier for its copy (#554, migration 192; ClaimToken.hpp): recorded, never logged.
[[nodiscard]] json verifierReceived(const vh::peer::Record& from, const json& payload);
// objects and generations also answer a linked server whose claim of an orphaned copy was verified (Orphans.hpp), for
// that copy, read-only; delete, retention and the verifier stay the key owner's.

}
