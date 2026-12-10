#pragma once

#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/mirror/OpaqueRetention.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "ops/Actor.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Opaque copies, for a person (#554 slice B+C; .claude/context/opaque-mirror.md), shared by `vh mirror opaque ...` and
// the ws mirror.opaque.* commands. The protocol is mirror::opaque (mirror/opaque/Offer.hpp); this layer authorizes and
// resolves. No data flows to an opaque copy yet: an accepted offer leaves an empty opaque vault on the host.
//
// Who may:
//   - offer, cancel and status on the core (the server that owns the vault's keys): the vault's owner, a super admin,
//     or a person whose admin role holds "Offer vaults as opaque copies" (admin.mirror.offer_opaque) together with
//     the vault's admin Edit permission and the right to assign the vault's roles to that linked server
//     (vault.roles.assign with the server as the subject, as ops::peer_policy's per-vault role for a linked server).
//     Status needs the bit with the vault's admin Edit. (mirror.add's own rule asks the assignment right with no
//     subject, which the role-assignment guard never grants to anyone but a super admin.)
//   - pending, accept, decline on the host, and list (every offer and link on either side): super admins of this
//     server only. Accepting is explicit: no setting accepts an opaque copy on its own.
// Never an agent (MCP, `vh mcp`), a scoped device, a relayed device or a linked server's session: Refused
// "peer_forbidden" (ops::peer_policy::requirePerson; the router and the MCP catalog refuse first).
namespace vh::ops::opaque_mirrors {

using db::query::mirror::OpaqueLink;

struct OfferRequest {
    uint32_t vault_id{};
    std::string peer{};                    // as ops::peers names one: id, node id, key or prefix, name
    std::optional<uint32_t> retention{};   // 1..1000 manifest generations; the default from config.yaml otherwise
};
// The preconditions (mirror::opaque::checkVault, each with its code), then the keys step-up in the console (target
// mirror.opaque.offer:<vault>, as vault.remote.attach asks: the vault's ciphertext leaves this node), then the offer,
// which the offer service sends.
[[nodiscard]] OpaqueLink offer(const Actor& actor, const OfferRequest& request);

// `ref`: the row's number here or its link uid. On the core, an offer the host has not accepted yet ends on both
// servers (opaque_copy_held for an accepted copy: end it).
[[nodiscard]] OpaqueLink cancel(const Actor& actor, const std::string& ref);

// #554 slice G1 (mirror/opaque/Teardown.hpp). On the core, the owner ends an accepted copy, whatever its publish state
// and whether or not its vault still exists: `removeCopy` true removes the ciphertext the other server holds, false
// keeps it there (closed, for its operator). The same people as cancel (a super admin when the vault is gone); removing
// takes the data-destroy step-up in the console, bound to the link (mirror.opaque.end:<link>), as mirror.cancel
// --remove-copy does for a keyed mirror's copy. Publishing stops at once; the host is told when reachable.
[[nodiscard]] OpaqueLink end(const Actor& actor, const std::string& ref, bool removeCopy);
// On the host, a super admin removes a copy this server holds (linked, ended and kept, or orphaned by an unlink): the
// opaque vault and everything of it go; the owner is told when it still thinks it linked. The data-destroy step-up in
// the console, bound to the link (mirror.opaque.remove:<link>), as removing an orphaned keyed copy asks it.
[[nodiscard]] OpaqueLink remove(const Actor& actor, const std::string& ref);

// #554: the orphaned opaque copies the linked server `peerRef` holds and shows this server (it does so only when it lets
// this server share vaults with it: its accept_vaults for this server), as facts only (display name, sizes, counts, the
// former owner's node id, whether a claim can be verified there). Super admins of this server, a person. Refused as
// mirror::opaque::orphans::listOn refuses (opaque_orphans_not_shared, peer_link_down, opaque_not_supported,
// host_unreachable), peer_not_linked for a revoked server.
[[nodiscard]] std::vector<vh::mirror::opaque::orphans::Orphan> orphans(const Actor& actor, const std::string& peerRef);

// #554 retention (mirror/opaque/Retention.hpp): how long a copy whose link has ended is kept. Super admins of this
// server, a person (never an agent, scoped or relayed device). `retain`: one copy; on the core (the key owner) only
// the ask (`change.ask`), on the server that holds it only its own policy (keep_removed, own_days, at_end; Invalid
// otherwise). `setRetainDefault`: a linked server's settings here, both sides. Turning at_end to discard (the copy goes
// when its retention ends) takes the data-destroy step-up in the console, bound to the link
// (mirror.opaque.retain:<link>) or the linked server (mirror.opaque.retain_default:<peer id>); nothing else asks one.
[[nodiscard]] OpaqueLink retain(const Actor& actor, const std::string& ref,
                                const vh::mirror::opaque::retention::Change& change);
[[nodiscard]] db::query::mirror::OpaquePeerRetention retainDefault(const Actor& actor, const std::string& peerRef);
[[nodiscard]] db::query::mirror::OpaquePeerRetention setRetainDefault(const Actor& actor, const std::string& peerRef,
                                                                      const vh::mirror::opaque::retention::Change& change);
// {peer: {id, node_id, name}, ask_days, keep_removed, own_days, at_end, set_by, set_at}.
[[nodiscard]] nlohmann::json toJson(const db::query::mirror::OpaquePeerRetention& settings, const vh::peer::Record& peer);

// The core's rows of one vault (offers and links, newest first).
[[nodiscard]] std::vector<OpaqueLink> status(const Actor& actor, uint32_t vaultId);
// Every row on this server, both sides, newest first (finished ones included).
[[nodiscard]] std::vector<OpaqueLink> list(const Actor& actor);

// The host: offers waiting for a super admin, accepted (the empty opaque vault is created) or declined.
[[nodiscard]] std::vector<OpaqueLink> pending(const Actor& actor);
[[nodiscard]] OpaqueLink accept(const Actor& actor, const std::string& ref);
[[nodiscard]] OpaqueLink decline(const Actor& actor, const std::string& ref);

// "Sync now" (#554 slice E): publishes the vault's opaque chain when the vault changed and brings this accepted copy to
// its head (mirror/opaque/Publisher.hpp). `ref`: the core row's number or link uid. The same rule as offer (the vault's
// owner, a super admin, or the admin bit with the vault's rights for that server); never an agent. The row after it,
// whose `publish` says how it went (a host or link that is down is a state, not an error). `background`: the publish
// runs on a transfer thread of the link service (peer::Transfers::spawn) and the row is returned at once with its
// publish state `publishing` (the console); without a link service it runs inline. The CLI waits.
[[nodiscard]] OpaqueLink sync(const Actor& actor, const std::string& ref, bool background = false);

// Whether `actor` may offer the vault to that linked server (the rule above), without throwing.
[[nodiscard]] bool mayOffer(const Actor& actor, uint32_t vaultId, uint32_t peerId);

// {id, link_uid, side, peer: {id, node_id, name, revoked} | null, vault_uid, vault_id, display_name, size_bytes,
//  retention, retention_override, owner_node_id, owner_key_fingerprint, state, told, reason, detail, attempts,
//  last_error, created_at, updated_at, expires_at, linked_at, finished_at, remove_copy, copy, purge_copy, boundary,
//  retain (mirror::opaque::retention::linkJson), publish}: `publish` is a core row's
//  publish status (mirror::opaque::publisher::statusJson), null on the host's side.
[[nodiscard]] nlohmann::json toJson(const OpaqueLink& link);
// The same with the linked server given (nullopt: unknown here) and `publish` null: DB-free.
[[nodiscard]] nlohmann::json toJson(const OpaqueLink& link, const std::optional<vh::peer::Record>& peer);
// The boundary an opaque copy states (what the host holds and what it never gets), as the console and CLI show it.
[[nodiscard]] nlohmann::json boundaryJson();

}
