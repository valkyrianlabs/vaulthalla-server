#include "ops/OpaqueMirrors.hpp"

#include "auth/stepup/StepUp.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/vault/Vault.hpp"
#include "identities/User.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "ops/PeerPolicy.hpp"
#include "ops/Peers.hpp"
#include "rbac/permission/admin/Mirror.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Roles.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "vault/model/Vault.hpp"

#include <vl/keykit/uid.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>

namespace vh::ops::opaque_mirrors {

namespace ops_opaque_mirrors_detail {

using L = db::query::mirror::OpaqueLinks;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using RolePerm = rbac::permission::vault::RolePermissions;

void requireSuperAdmin(const Actor& actor, const std::string& what) {
    peer_policy::requirePerson(actor, what);
    if (!actor->isSuperAdmin())
        throw Denied(peer_policy::refusalFor(actor, "this is for super admins of this server", what));
}

std::shared_ptr<vault::model::Vault> liveVault(const uint32_t vaultId) {
    if (vaultId == 0) throw Invalid("vault ID must be a positive integer");
    // An opaque vault held here raises the gate's own refusal (opaque_vault): it is not this server's to offer.
    auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault) throw NotFound("no vault with ID " + std::to_string(vaultId));
    return vault;
}

// The vault's owner, a super admin, or the admin bit with the right to manage the vault and to assign vault roles to
// that linked server (the decision of which servers hold the vault, as ops::peer_policy's per-vault role for a linked
// server). Without a server (status): the bit with the vault's admin Edit.
bool allowed(const Actor& actor, const std::shared_ptr<vault::model::Vault>& vault, const std::optional<uint32_t> peerId) {
    if (actor->isSuperAdmin() || vault->owner_id == actor->id) return true;
    if (!actor->mirrorPerms().canOfferOpaque()) return false;
    if (!rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Edit, .vault = vault}))
        return false;
    if (!peerId) return true;
    return rbac::resolver::Vault::has<RolePerm>({.user = actor, .permission = RolePerm::Assign,
                                                 .target_subject_type = "peer", .target_subject_id = *peerId,
                                                 .vault_id = vault->id});
}

void requireOfferer(const Actor& actor, const std::shared_ptr<vault::model::Vault>& vault,
                    const std::optional<uint32_t> peerId, const std::string& what) {
    peer_policy::requirePerson(actor, what);
    if (!allowed(actor, vault, peerId))
        throw Denied(peer_policy::refusalFor(
            actor,
            "offering vault '" + vault->name + "' as an opaque copy takes its owner, a super admin, or an admin role "
                "holding \"Offer vaults as opaque copies\" (admin.mirror.offer_opaque) with the vault's edit permission "
                "and the right to assign its vault roles to that server",
            what));
}

bool digitsOnly(const std::string& s) {
    return !s.empty() && s.size() <= 9 && std::ranges::all_of(s, [](const unsigned char c) { return std::isdigit(c) != 0; });
}

OpaqueLink linkByRef(const std::string& ref) {
    std::optional<OpaqueLink> found;
    if (digitsOnly(ref)) found = L::byId(static_cast<uint32_t>(std::strtoul(ref.c_str(), nullptr, 10)));
    else if (ref.size() == 36) {
        found = L::byUid(ref, "host");
        if (!found) found = L::byUid(ref, "core");
    }
    if (!found) throw NotFound("no opaque copy offer or link '" + ref + "' (vh mirror opaque list)");
    return *found;
}

}

bool mayOffer(const Actor& actor, const uint32_t vaultId, const uint32_t peerId) {
    try {
        const auto vault = ops_opaque_mirrors_detail::liveVault(vaultId);
        ops_opaque_mirrors_detail::requireOfferer(actor, vault, peerId, "offer a vault as an opaque copy");
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

OpaqueLink offer(const Actor& actor, const OfferRequest& request) {
    using namespace ops_opaque_mirrors_detail;
    requireActor(actor);
    const auto vault = liveVault(request.vault_id);
    if (request.peer.empty()) throw Invalid("a linked server is required (--to <server>)");
    const auto peer = peers::resolveRef(request.peer);
    requireOfferer(actor, vault, peer.id, "offer a vault to a linked server as an opaque copy");
    if (request.retention && (*request.retention < 1 || *request.retention > 1000))
        throw Invalid("retention is 1 to 1000 manifest generations");
    // Preconditions before the step-up: a refusal is said without asking for anything.
    vh::mirror::opaque::checkVault(vault->id, peer);
    // The vault's ciphertext (and later its recovery-wrapped keys) leaves this node, as when an encrypted upstream is
    // attached to it (vault.remote.attach): the same keys step-up in the console, bound to the vault.
    auth::stepup::require(auth::stepup::Family::Keys, "mirror.opaque.offer:" + std::to_string(vault->id));
    return vh::mirror::opaque::offerVault(vault->id, peer, request.retention, actor->id, actor->name());
}

OpaqueLink cancel(const Actor& actor, const std::string& ref) {
    using namespace ops_opaque_mirrors_detail;
    requireActor(actor);
    const auto link = linkByRef(ref);
    if (link.side == "host") {
        requireSuperAdmin(actor, "end an opaque copy offer a linked server made");
        throw Invalid("that is an offer this server received: decline it (vh mirror opaque decline " +
                      std::to_string(link.id) + ")");
    }
    if (!link.vault_id) {
        requireSuperAdmin(actor, "cancel an opaque copy offer whose vault is gone");
    } else {
        const auto vault = liveVault(*link.vault_id);
        requireOfferer(actor, vault, link.peer_id, "cancel an opaque copy offer");
    }
    return vh::mirror::opaque::cancelOnCore(link, actor->id, actor->name());
}

OpaqueLink sync(const Actor& actor, const std::string& ref, const bool background) {
    using namespace ops_opaque_mirrors_detail;
    requireActor(actor);
    const auto link = linkByRef(ref);
    if (link.side != "core") {
        requireSuperAdmin(actor, "publish an opaque copy");
        throw Invalid("that is a copy this server holds for another server: only its key owner publishes to it");
    }
    if (!link.vault_id) {
        requireSuperAdmin(actor, "publish an opaque copy whose vault is gone");
        throw Refused(std::string(vh::mirror::opaque::publisher::kNotLinked), "the vault of that copy is gone");
    }
    const auto vault = liveVault(*link.vault_id);
    requireOfferer(actor, vault, link.peer_id, "publish a vault to its opaque copy");
    if (link.state != "linked")
        throw Refused(std::string(vh::mirror::opaque::publisher::kNotLinked),
                      "that offer has not been accepted (state " + link.state + "): nothing is published to it");
    // Through the publisher service while it runs, so a manual sync never runs alongside its publish of the copy.
    if (const auto service = vh::mirror::opaque::PublishService::active();
        service && service->syncNow(link.id, !background))
        return L::byId(link.id).value_or(link);
    if (background && vh::mirror::opaque::publisher::publishInBackground(link)) return link;
    (void)vh::mirror::opaque::publisher::publish(link, std::time(nullptr));
    return L::byId(link.id).value_or(link);
}

std::vector<OpaqueLink> status(const Actor& actor, const uint32_t vaultId) {
    using namespace ops_opaque_mirrors_detail;
    requireActor(actor);
    const auto vault = liveVault(vaultId);
    requireOfferer(actor, vault, std::nullopt, "see a vault's opaque copies");
    return L::forVault(vaultId, "core");
}

std::vector<OpaqueLink> list(const Actor& actor) {
    using namespace ops_opaque_mirrors_detail;
    requireSuperAdmin(actor, "list opaque copy offers and links");
    return L::list("", false);
}

std::vector<OpaqueLink> pending(const Actor& actor) {
    using namespace ops_opaque_mirrors_detail;
    requireSuperAdmin(actor, "see the opaque copies linked servers offer this one");
    std::vector<OpaqueLink> out;
    for (auto& l : L::list("host", true))
        if (l.state == "pending") out.push_back(std::move(l));
    return out;
}

OpaqueLink accept(const Actor& actor, const std::string& ref) {
    using namespace ops_opaque_mirrors_detail;
    requireSuperAdmin(actor, "accept an opaque copy from a linked server");
    const auto link = linkByRef(ref);
    if (link.side != "host") throw Invalid("that offer is one this server made, not one it received");
    return vh::mirror::opaque::accept(link, actor->id, actor->name());
}

OpaqueLink decline(const Actor& actor, const std::string& ref) {
    using namespace ops_opaque_mirrors_detail;
    requireSuperAdmin(actor, "decline an opaque copy from a linked server");
    const auto link = linkByRef(ref);
    if (link.side != "host") throw Invalid("that offer is one this server made, not one it received");
    return vh::mirror::opaque::decline(link, actor->id, actor->name());
}

nlohmann::json boundaryJson() {
    return {{"version", std::string(vh::mirror::opaque::wire::kBoundary)},
            {"holds", {"ciphertext", "sizes", "hashes", "display_name", "owner_node_id", "key_fingerprint"}},
            {"never", {"keys", "names", "paths"}}};
}

nlohmann::json toJson(const OpaqueLink& l) {
    auto j = toJson(l, db::query::peer::Peers::byId(l.peer_id));
    if (l.side == "core") j["publish"] = vh::mirror::opaque::publisher::statusJson(l);
    return j;
}

nlohmann::json toJson(const OpaqueLink& l, const std::optional<vh::peer::Record>& p) {
    using nlohmann::json;
    const auto opt = [](const auto& v) { return v ? json(*v) : json(nullptr); };
    const auto time = [](const std::optional<std::time_t>& t) {
        return t ? json(static_cast<int64_t>(*t)) : json(nullptr);
    };
    json peer = nullptr;
    if (p) peer = {{"id", p->id}, {"node_id", p->node_id}, {"name", p->name}, {"revoked", p->revoked()}};
    return {{"id", l.id},
            {"link_uid", l.link_uid},
            {"side", l.side},
            {"peer_id", l.peer_id},
            {"peer", std::move(peer)},
            {"vault_uid", vl::keykit::toBase32(l.vault_uid)},
            {"vault_id", opt(l.vault_id)},
            {"display_name", l.display_name},
            {"size_bytes", l.size_bytes},
            {"retention", l.retention},
            {"retention_override", l.retention_override},
            {"owner_node_id", l.owner_node_id},
            {"owner_key_fingerprint", l.owner_key_fingerprint},
            {"state", l.state},
            {"told", !l.notify},
            {"reason", opt(l.reason)},
            {"detail", opt(l.detail)},
            {"attempts", l.attempts},
            {"last_error", opt(l.last_error)},
            {"created_at", static_cast<int64_t>(l.created_at)},
            {"updated_at", static_cast<int64_t>(l.updated_at)},
            {"expires_at", static_cast<int64_t>(l.expires_at)},
            {"linked_at", time(l.linked_at)},
            {"finished_at", time(l.finished_at)},
            {"boundary", boundaryJson()},
            {"publish", nullptr}};
}

}
