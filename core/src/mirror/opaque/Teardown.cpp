#include "mirror/opaque/Teardown.hpp"

#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Wire.hpp"

#include "audit/Trail.hpp"
#include "db/query/peer/Peer.hpp"
#include "log/Registry.hpp"
#include "mirror/start/Start.hpp"
#include "ops/Error.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>

namespace vh::mirror::opaque {

namespace opaque_teardown_detail {

using L = vh::db::query::mirror::OpaqueLinks;
namespace store = vh::vault::opaque;

void wakeOffers() { vh::mirror::start::Service::instance()->wake(); }

json reasonOf(const OpaqueLink& l) { return l.reason ? json(*l.reason) : json(nullptr); }

// The link is no longer published to: a delivery under way stops before its next message, the service forgets it,
// and the vault's chain goes when no copy of it is linked any more.
void stoppedPublishing(const OpaqueLink& l) {
    publisher::noteEnded(l.link_uid);
    PublishService::instance()->linksChanged();
    if (const auto active = PublishService::active(); active && active != PublishService::instance())
        active->linksChanged();
    if (!l.vault_id) return;
    try {
        (void)chain::forget(*l.vault_id);
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[opaque mirror] Vault {}: its opaque chain could not be dropped: {}", *l.vault_id,
                                    e.what());
    }
}

// A host row's copy closed (kept for the operator); a vault already gone is fine.
void closeCopy(const OpaqueLink& l) {
    if (!l.vault_id) return;
    try {
        store::close(*l.vault_id);
    } catch (const ops::NotFound&) {
    }
}

// A host row's copy removed; a vault already gone is fine (removed meanwhile). opaque_vault_busy propagates.
void removeHeldCopy(const OpaqueLink& l) {
    if (!l.vault_id) return;
    try {
        (void)store::remove(*l.vault_id);
    } catch (const ops::NotFound&) {
    }
}

// The caller of a peer.opaque.* message about a host row: the row's key owner by its peer row (node id and a pinned
// key), as the other handlers check the opaque vault's recorded owner; anything else is not_found.
OpaqueLink hostRowFor(const vh::peer::Record& from, const json& p) {
    const auto row = L::byUid(p.at("link_uid").get<std::string>(), "host");
    if (!row || row->peer_id != from.id || row->owner_node_id != from.node_id ||
        !isPinnedFingerprint(from, row->owner_key_fingerprint))
        throw ops::NotFound("no such opaque copy is held here for this server");
    if (*vl::keykit::fromBase32(p.at("vault_uid").get<std::string>()) != row->vault_uid)
        throw ops::NotFound("no such opaque copy is held here for this server");
    return *row;
}

std::string copyOf(const OpaqueLink& l) {
    if (l.copy_outcome) return *l.copy_outcome;
    return std::string(kCopyMissing);
}

}

// ---- the core -----------------------------------------------------------------------------------------------------------

OpaqueLink endOnCore(const OpaqueLink& link, const bool removeCopy, const std::optional<uint32_t> actorId,
                     const std::string& actorName, const std::string_view reason) {
    using namespace opaque_teardown_detail;
    if (link.side != "core")
        throw ops::Invalid("that is a copy this server holds for another server: its key owner ends it, or remove it "
                           "here (vh mirror opaque remove " + std::to_string(link.id) + ")");
    const auto choice = removeCopy ? std::string("--remove-copy") : std::string("--keep-copy");
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        const auto now = L::byId(link.id);
        if (!now) throw ops::NotFound("no opaque copy " + std::to_string(link.id));
        if (now->state == "ending" || now->state == "ended") {
            // Repeated: the same choice (or none could be made: its host removed it, or the servers were unlinked)
            // is the settled state.
            if (!now->remove_copy || *now->remove_copy == removeCopy) return *now;
            throw ops::Refused(now->state == "ending" ? "opaque_copy_ending" : "opaque_copy_ended",
                               fmt::format("that copy is {} already with {}", now->state,
                                           *now->remove_copy ? "--remove-copy" : "--keep-copy"));
        }
        if (now->state == "offered")
            throw ops::Refused("opaque_offer_open", "that offer has not been accepted: cancel it (vh mirror opaque "
                                                    "cancel " + std::to_string(now->id) + ")");
        if (now->state != "linked")
            throw ops::Refused("opaque_offer_finished", "that offer is " + now->state + " already");
        moved = L::transition(now->id, {"linked"},
                              {.to = "ending", .notify = true, .reason = std::string(reason), .decided_by = actorId,
                               .remove_copy = removeCopy, .drop_publish = true});
    }
    if (!moved) throw ops::Conflict("the copy moved on meanwhile");
    stoppedPublishing(*moved);
    audit::record({.action = "opaque.mirror.end", .actor_id = actorId, .actor = actorName, .vault_id = moved->vault_id,
                   .details = {{"peer", moved->peer_id}, {"side", "core"}, {"link_uid", moved->link_uid},
                               {"remove_copy", removeCopy}, {"reason", std::string(reason)}}},
                  fmt::format("[opaque mirror] {} ended opaque copy {} of vault {} on linked server {} ({}); the server "
                              "is told when it is reachable",
                              actorName.empty() ? std::string("the server") : actorName, moved->id,
                              moved->vault_id.value_or(0), moved->peer_id, choice));
    wakeOffers();
    return *moved;
}

json endPayload(const OpaqueLink& l) {
    json members{{"link_uid", l.link_uid},
                 {"vault_uid", vl::keykit::toBase32(l.vault_uid)},
                 {"remove_copy", l.remove_copy.value_or(false)}};
    // The owner's retention ask as it stands now (Retention.hpp), to a host that knows the member.
    if (retention::supported(l.peer_id)) members["retain_days"] = retention::wireAsk(l);
    return wire::build(wire::kEnd, members);
}

void endTold(const OpaqueLink& link, const std::string& copy,
             const std::optional<db::query::mirror::HolderReport>& report) {
    using namespace opaque_teardown_detail;
    const auto outcome = copy == kCopyRemoved || copy == kCopyKept ? copy : std::string(kCopyMissing);
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        moved = L::transition(link.id, {"ending"}, {.to = "ended", .notify = false, .copy_outcome = outcome});
    }
    if (!moved) return;
    if (report) L::recordReport(moved->id, *report);
    // The owner asked for removal and the holder's policy kept the copy: said, with its date (or that it is held).
    const bool keptAnyway = moved->remove_copy.value_or(false) && outcome == kCopyKept;
    json details{{"peer", moved->peer_id}, {"side", "core"}, {"link_uid", moved->link_uid},
                 {"remove_copy", moved->remove_copy.value_or(false)}, {"copy", outcome}};
    if (report && outcome == kCopyKept)
        details["discard_at"] = report->discard_at ? json(static_cast<int64_t>(*report->discard_at)) : json(nullptr);
    audit::record({.action = "opaque.mirror.ended", .outcome = audit::Outcome::Info, .vault_id = moved->vault_id,
                   .details = details},
                  fmt::format("[opaque mirror] linked server {} was told opaque copy {} ended; its copy: {}{}",
                              moved->peer_id, moved->id, outcome,
                              !keptAnyway ? std::string()
                              : report && report->discard_at
                                  ? fmt::format(" (that server keeps copies it is asked to remove; it discards it at {})",
                                                static_cast<int64_t>(*report->discard_at))
                                  : std::string(" (that server keeps copies it is asked to remove)")));
}

json removedReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_teardown_detail;
    const auto& p = wire::parse(wire::kRemoved, payload);
    std::optional<OpaqueLink> moved;
    OpaqueLink row;
    {
        std::scoped_lock lock(stepMutex());
        const auto found = L::byUid(p.at("link_uid").get<std::string>(), "core");
        if (!found || found->peer_id != from.id) throw ops::NotFound("no such opaque copy");
        if (*vl::keykit::fromBase32(p.at("vault_uid").get<std::string>()) != found->vault_uid)
            throw ops::NotFound("no such opaque copy");
        row = *found;
        if (row.state == "linked")
            moved = L::transition(row.id, {"linked"},
                                  {.to = "ended", .notify = false, .reason = std::string(kHostRemoved),
                                   .detail = "the linked server's operator removed the copy",
                                   .copy_outcome = std::string(kCopyRemoved), .drop_publish = true});
        else if (row.state == "ending")   // the owner was ending it: it is gone there either way
            moved = L::transition(row.id, {"ending"},
                                  {.to = "ended", .notify = false, .copy_outcome = std::string(kCopyRemoved)});
    }
    if (!moved) return wire::reply(wire::kRemoved, {{"state", L::byId(row.id).value_or(row).state}});
    stoppedPublishing(*moved);
    audit::record({.action = "opaque.mirror.removed", .outcome = audit::Outcome::Info, .vault_id = moved->vault_id,
                   .details = {{"peer", from.id}, {"node_id", from.node_id}, {"side", "core"},
                               {"link_uid", moved->link_uid}, {"reason", reasonOf(*moved)}}},
                  fmt::format("[opaque mirror] linked server {} removed opaque copy {} of vault {}: nothing is "
                              "published to it any more",
                              from.id, moved->id, moved->vault_id.value_or(0)),
                  spdlog::level::warn);
    return wire::reply(wire::kRemoved, {{"state", moved->state}});
}

// ---- the host -----------------------------------------------------------------------------------------------------------

json endReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_teardown_detail;
    const auto& p = wire::parse(wire::kEnd, payload);
    const bool wantsRemoval = p.at("remove_copy").get<bool>();
    std::optional<OpaqueLink> moved;
    OpaqueLink row;
    bool keptByPolicy = false;
    {
        std::scoped_lock lock(stepMutex());
        row = hostRowFor(from, p);
        if (row.state == "linked") {
            // The owner's ask as it stands at the end (Retention.hpp), and whether this server keeps a copy that server
            // asks to remove: then it is closed with its retention clock, not removed.
            if (row.vault_id && p.contains("retain_days"))
                retention::askReceived(*row.vault_id, p.at("retain_days").get<uint32_t>());
            keptByPolicy = wantsRemoval && row.vault_id && retention::keepsRemoved(*row.vault_id);
            if (wantsRemoval && !keptByPolicy) {
                removeHeldCopy(row);
                moved = L::transition(row.id, {"linked"},
                                      {.to = "removed", .notify = false, .reason = std::string(kEndedByOwner),
                                       .remove_copy = true, .copy_outcome = std::string(kCopyRemoved)});
            } else {
                closeCopy(row);
                moved = L::transition(row.id, {"linked"},
                                      {.to = "ended", .notify = false, .reason = std::string(kEndedByOwner),
                                       .detail = keptByPolicy ? std::optional<std::string>(
                                                                    "the key owner asked to remove it; this server "
                                                                    "keeps the copies that server removes")
                                                              : std::nullopt,
                                       .remove_copy = wantsRemoval, .copy_outcome = std::string(kCopyKept)});
            }
        } else if (row.state == "pending") {   // never accepted: nothing is held
            moved = L::transition(row.id, {"pending"},
                                  {.to = "cancelled", .notify = false, .reason = std::string(kEndedByOwner),
                                   .remove_copy = wantsRemoval, .copy_outcome = std::string(kCopyMissing)});
        }
    }
    // What this server does with a copy it kept (Retention.hpp), to an owner that knows the members.
    const auto answer = [&](const OpaqueLink& now) {
        json out{{"state", now.state}, {"copy", copyOf(now)}};
        if (copyOf(now) == kCopyKept && now.vault_id && retention::supported(from.id)) {
            try {
                const auto policy = retention::policyOf(*now.vault_id);
                out.update(retention::reportOf(policy));
                if (policy.discard_at) out["discard_at"] = static_cast<int64_t>(*policy.discard_at);
            } catch (const ops::NotFound&) {
            }
        }
        return wire::reply(wire::kEnd, out);
    };
    if (!moved) return answer(L::byId(row.id).value_or(row));   // repeated, or a row with no copy: the settled state
    audit::record({.action = "opaque.mirror.end", .outcome = audit::Outcome::Info, .vault_id = row.vault_id,
                   .details = {{"peer", from.id}, {"node_id", from.node_id}, {"side", "host"},
                               {"link_uid", moved->link_uid}, {"remove_copy", wantsRemoval}, {"copy", copyOf(*moved)},
                               {"kept_by_policy", keptByPolicy}, {"by", "peer"}}},
                  fmt::format("[opaque mirror] linked server {} ended its opaque copy {} here: the copy is {}",
                              from.id, moved->id,
                              copyOf(*moved) == kCopyKept ? std::string(keptByPolicy ? "kept though removal was asked "
                                                                                       "(this server keeps that "
                                                                                       "server's removed copies), "
                                                                                     : "kept, ") +
                                                                "closed, until its retention ends or an operator "
                                                                "removes it (vh mirror opaque remove " +
                                                                std::to_string(moved->id) + ")"
                                                          : copyOf(*moved)));
    wakeOffers();
    return answer(*moved);
}

OpaqueLink removeOnHost(const OpaqueLink& link, const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace opaque_teardown_detail;
    if (link.side != "host")
        throw ops::Invalid("this server is that copy's key owner: end it instead (vh mirror opaque end " +
                           std::to_string(link.id) + " --remove-copy | --keep-copy)");
    std::optional<OpaqueLink> moved;
    std::string before;
    {
        std::scoped_lock lock(stepMutex());
        const auto now = L::byId(link.id);
        if (!now) throw ops::NotFound("no opaque copy " + std::to_string(link.id));
        before = now->state;
        if (now->state == "removed") return *now;   // repeated
        if (now->state == "pending")
            throw ops::Refused("opaque_offer_open", "that offer has not been accepted: decline it (vh mirror opaque "
                                                    "decline " + std::to_string(now->id) + ")");
        if (now->state != "linked" && now->state != "ended")
            throw ops::Refused("opaque_copy_not_held", "no copy is held here for that link (it is " + now->state + ")");
        removeHeldCopy(*now);
        // The owner is told only of a copy it still thinks linked, and only while it is a linked server.
        const auto peer = vh::db::query::peer::Peers::byId(now->peer_id);
        const bool tell = now->state == "linked" && peer && !peer->revoked();
        moved = L::transition(now->id, {"linked", "ended"},
                              {.to = "removed", .notify = tell, .reason = std::string(kRemovedByHost),
                               .decided_by = actorId, .copy_outcome = std::string(kCopyRemoved)});
    }
    if (!moved) throw ops::Conflict("the copy moved on meanwhile");
    audit::record({.action = "opaque.mirror.remove", .actor_id = actorId, .actor = actorName,
                   .details = {{"peer", moved->peer_id}, {"side", "host"}, {"link_uid", moved->link_uid},
                               {"was", before}, {"told", moved->notify}}},
                  fmt::format("[opaque mirror] {} removed opaque copy {} held here for linked server {}{}", actorName,
                              moved->id, moved->peer_id, moved->notify ? "; that server is told" : ""));
    wakeOffers();
    return *moved;
}

void withdrawnOnHost(const OpaqueLink& link) {
    using namespace opaque_teardown_detail;
    std::optional<OpaqueLink> moved;
    bool kept = false;
    {
        std::scoped_lock lock(stepMutex());
        const auto now = L::byId(link.id);
        if (!now || now->side != "host" || now->state != "linked") return;
        // The copy was just created and nothing could be published to an offer the core no longer has: it should hold
        // nothing. Holding anything, it is kept (closed) for the operator rather than deleted on an assumption.
        if (now->vault_id)
            if (const auto r = vh::vault::opaque::readout(*now->vault_id);
                r.object_count > 0 || r.last_generation.has_value())
                kept = true;
        if (kept) {
            closeCopy(*now);
            moved = L::transition(now->id, {"linked"},
                                  {.to = "ended", .notify = false, .reason = std::string(kCancelCrossedAccept),
                                   .detail = "the key owner had withdrawn the offer; the copy held data, so it is "
                                             "kept, closed, until an operator removes it",
                                   .copy_outcome = std::string(kCopyKept)});
        } else {
            removeHeldCopy(*now);
            moved = L::transition(now->id, {"linked"},
                                  {.to = "cancelled", .notify = false, .reason = std::string(kCancelCrossedAccept),
                                   .detail = "the key owner had withdrawn the offer before it was accepted",
                                   .copy_outcome = std::string(kCopyRemoved)});
        }
    }
    if (!moved) return;
    audit::record({.action = "opaque.mirror.cancel", .outcome = audit::Outcome::Info,
                   .details = {{"peer", moved->peer_id}, {"side", "host"}, {"link_uid", moved->link_uid},
                               {"reason", std::string(kCancelCrossedAccept)}, {"copy", copyOf(*moved)},
                               {"by", "peer"}}},
                  fmt::format("[opaque mirror] linked server {} had withdrawn opaque copy offer {} before it was "
                              "accepted here: the copy is {}",
                              moved->peer_id, moved->id, kept ? "kept, closed (it held data)" : "removed"));
}

// ---- either end ---------------------------------------------------------------------------------------------------------

void endUnlinked(const OpaqueLink& link) {
    using namespace opaque_teardown_detail;
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        const auto now = L::byId(link.id);
        if (!now || now->finished()) return;
        if (now->state == "offered" || now->state == "pending") {
            moved = L::transition(now->id, {"offered", "pending"},
                                  {.to = "cancelled", .notify = false, .reason = std::string(kUnlinked)});
        } else if (now->side == "core" && now->state == "linked") {
            moved = L::transition(now->id, {"linked"},
                                  {.to = "ended", .notify = false, .reason = std::string(kUnlinked),
                                   .detail = "the servers were unlinked; the copy there is kept until its operator "
                                             "removes it",
                                   .drop_publish = true});
        } else if (now->side == "core" && now->state == "ending") {
            moved = L::transition(now->id, {"ending"},
                                  {.to = "ended", .notify = false, .reason = std::string(kUnlinkedBeforeTold),
                                   .detail = "the servers were unlinked before the other server was told: its copy "
                                             "remains there until its operator removes it"});
        } else if (now->side == "host" && now->state == "linked") {
            closeCopy(*now);
            moved = L::transition(now->id, {"linked"},
                                  {.to = "ended", .notify = false, .reason = std::string(kUnlinked),
                                   .detail = "the servers were unlinked; the copy is kept, closed, until an operator "
                                             "removes it",
                                   .copy_outcome = std::string(kCopyKept)});
        }
    }
    if (!moved) return;
    if (moved->side == "core" && link.state == "linked") stoppedPublishing(*moved);
    audit::record({.action = "opaque.mirror.unlinked", .outcome = audit::Outcome::Info, .vault_id = moved->vault_id,
                   .details = {{"peer", moved->peer_id}, {"side", moved->side}, {"link_uid", moved->link_uid},
                               {"was", link.state}, {"reason", reasonOf(*moved)}}},
                  fmt::format("[opaque mirror] linked server {} is unlinked: opaque copy {} ({} side) is {} ({})",
                              moved->peer_id, moved->id, moved->side, moved->state,
                              moved->reason.value_or("unlinked")));
}

// ---- deleting a vault that has copies -----------------------------------------------------------------------------------

std::optional<CopyFate> copyFateFrom(const std::optional<std::string>& text) {
    if (!text) return std::nullopt;
    if (*text == "remove") return CopyFate::Remove;
    if (*text == "keep") return CopyFate::Keep;
    throw ops::Invalid("opaque_copies is remove or keep");
}

std::vector<OpaqueLink> copiesOf(const uint32_t vaultId) { return opaque_teardown_detail::L::copiesOf(vaultId); }

void requireCopyChoice(const uint32_t vaultId, const std::optional<CopyFate>& choice) {
    if (choice) return;
    const auto copies = copiesOf(vaultId);
    if (copies.empty()) return;
    std::string links;
    for (std::size_t i = 0; i < copies.size(); ++i)
        links += (i == 0 ? "" : i + 1 == copies.size() ? " and " : ", ") + std::to_string(copies[i].id);
    throw ops::Refused("opaque_copy_choice_required",
                       fmt::format("vault {} has opaque copies on linked servers (link{} {}): say what its deletion "
                                   "does to them, --remove-copies (they are removed there when the vault is purged) or "
                                   "--keep-copies (they stay, and the vault can be recovered from them with vh vault "
                                   "recover --from-copy)",
                                   vaultId, copies.size() == 1 ? "" : "s", links));
}

void recordPurgeChoice(const uint32_t vaultId, const CopyFate fate) {
    (void)opaque_teardown_detail::L::setPurgeCopy(vaultId, fate == CopyFate::Remove ? "remove" : "keep");
    PublishService::instance()->linksChanged();   // not published to while the vault is pending deletion
}

void restored(const uint32_t vaultId) {
    (void)opaque_teardown_detail::L::setPurgeCopy(vaultId, std::nullopt);
    PublishService::instance()->linksChanged();   // published to again
}

void endForPurge(const uint32_t vaultId) {
    using namespace opaque_teardown_detail;
    for (const auto& l : copiesOf(vaultId)) {
        try {
            if (l.state == "offered") {
                std::optional<OpaqueLink> moved;
                {
                    std::scoped_lock lock(stepMutex());
                    moved = L::transition(l.id, {"offered"},
                                          {.to = "cancelled", .notify = true, .reason = std::string(kVaultDeleted)});
                }
                if (moved) wakeOffers();
            } else if (l.state == "linked" && l.purge_copy.value_or("keep") == "remove") {
                (void)endOnCore(l, true, std::nullopt, "the vault's purge", kVaultDeleted);
            }
            // keep: the link stays linked without its vault, so it can still be recovered from (vh vault recover
            // --from-copy) or ended later.
        } catch (const std::exception& e) {
            log::Registry::sync()->error("[opaque mirror] Vault {}: opaque copy {} could not be ended for the purge: {}",
                                         vaultId, l.id, e.what());
        }
    }
    (void)L::setPurgeCopy(vaultId, std::nullopt);
    PublishService::instance()->linksChanged();
}

}
