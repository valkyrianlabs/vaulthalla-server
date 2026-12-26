#include "mirror/opaque/Offer.hpp"

#include "db/query/mirror/OpaqueChain.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Rebind.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Teardown.hpp"
#include "mirror/opaque/Wire.hpp"

#include "audit/Trail.hpp"
#include "config/Registry.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/mirror/MirrorVault.hpp"
#include "db/query/mirror/OpaqueRetention.hpp"
#include "db/query/mirror/Start.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/vault/RemoteAttach.hpp"
#include "log/Registry.hpp"
#include "mirror/start/Start.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "vault/KeyAttestation.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>
#include <paths.h>
#include <sodium.h>

#include <sys/statvfs.h>

#include <algorithm>
#include <set>

namespace vh::mirror::opaque {

namespace opaque_offer_detail {

using L = vh::db::query::mirror::OpaqueLinks;
using SteadyClock = std::chrono::steady_clock;

std::time_t expiresAt() {
    return std::time(nullptr) + std::chrono::duration_cast<std::chrono::seconds>(kOfferLifetime).count();
}

// The vault's name cut to the display name's bound on a UTF-8 boundary.
std::string displayNameOf(std::string name) {
    if (name.size() <= wire::kMaxDisplayName) return name;
    std::size_t n = wire::kMaxDisplayName;
    while (n > 0 && (static_cast<unsigned char>(name[n]) & 0xC0) == 0x80) --n;
    name.resize(n);
    return name;
}

bool ok(const std::optional<json>& answer) { return answer && answer->value("status", "") == "OK"; }

json dataOf(const json& answer) {
    if (const auto d = answer.find("data"); d != answer.end() && d->is_object()) return *d;
    return json::object();
}

std::string codeOf(const json& answer) { return dataOf(answer).value("code", std::string()); }

std::string errorOf(const std::optional<json>& answer) {
    if (!answer) return "no answer from the linked server";
    if (const auto e = answer->find("error"); e != answer->end() && e->is_string()) return e->get<std::string>();
    const auto code = codeOf(*answer);
    return code.empty() ? std::string("refused") : code;
}

// A refusal of the offer itself that no retry changes: the host can't take this message as it is.
bool finalOfferRefusal(const std::string& code) {
    return code == "invalid" || code == "denied" || code == "unauthorized" || code == "not_found";
}

std::string peerLabel(const vh::peer::Record& p) { return fmt::format("{} ('{}')", p.node_id, p.name); }

void wake() { vh::mirror::start::Service::instance()->wake(); }

}

// ---- shared -------------------------------------------------------------------------------------------------------------

std::string fingerprintOf(const std::span<const uint8_t> publicKey) {
    std::array<uint8_t, crypto_hash_sha256_BYTES> digest{};
    crypto_hash_sha256(digest.data(), publicKey.data(), publicKey.size());
    std::string hex(digest.size() * 2 + 1, '\0');
    sodium_bin2hex(hex.data(), hex.size(), digest.data(), digest.size());
    hex.pop_back();
    return hex;
}

std::string ownFingerprint() { return fingerprintOf(vh::vault::attestation::currentPublicKey()); }

bool isPinnedFingerprint(const vh::peer::Record& peer, const std::string_view fingerprint) {
    return std::ranges::any_of(peer.attest_public_keys,
                               [&](const vh::peer::Key32& k) { return fingerprintOf(k) == fingerprint; });
}

uint32_t defaultRetention() { return vh::config::Registry::get().vaults.opaque.retained_generations; }

std::mutex& stepMutex() {
    static std::mutex m;
    return m;
}

// ---- the core -----------------------------------------------------------------------------------------------------------

void checkPeer(const vh::peer::Record& peer) {
    if (peer.revoked())
        throw ops::Refused("peer_not_linked", "server '" + peer.name + "' is unlinked: link it again first");
    const auto t = wire::transport();
    if (!t.upSince || !t.upSince(peer.id))
        throw ops::Refused("peer_link_down", "the link to server '" + peer.name + "' is down; offer the copy once it "
                                             "is up again (vh peer info " + std::to_string(peer.id) + ")");
    if (!t.supports || !t.supports(peer.id, vh::peer::kFeatureOpaqueCopy))
        throw ops::Refused("opaque_not_supported", "server '" + peer.name + "' runs a version that can't hold opaque "
                                                   "copies; upgrade it first");
}

void checkVault(const uint32_t vaultId, const vh::peer::Record& peer) {
    using Q = vh::db::query::mirror::MirrorStart;
    using vh::db::query::mirror::MirrorVaults;
    const auto facts = Q::facts(vaultId);
    if (!facts) throw ops::NotFound("no vault with ID " + std::to_string(vaultId));
    const auto& f = *facts;
    const auto name = "vault '" + f.name + "'";
    if (f.type == "opaque")
        throw ops::Refused("opaque_not_key_owner", name + " is an opaque vault held here for its key owner: only that "
                                                         "server can offer it");
    if (f.deleted)
        throw ops::Refused("vault_pending_deletion", name + " is scheduled for deletion: restore it before offering it");
    if (f.vault_uid == vh::crypto::id::ObjectUid{})
        throw ops::Refused("vault_unavailable", name + " has no permanent id here");
    if (const auto m = MirrorVaults::get(vaultId)) {
        if (m->role != "core")
            throw ops::Refused("opaque_not_key_owner", name + " is another server's vault, held here as its copy: only "
                                                              "its core, which owns its keys, can offer it");
        if (m->peer_id == peer.id)
            throw ops::Refused("opaque_already_held", name + " is mirrored with server '" + peer.name +
                                                          "' already, with its keys: a server holds a vault once");
    }
    if (const auto o = Q::activeOffer(f.vault_uid, "core"); o && o->peer_id == peer.id)
        throw ops::Refused("opaque_already_held", "a mirror of " + name + " to server '" + peer.name +
                                                      "' is starting: a server holds a vault once");
    if (opaque_offer_detail::L::open(f.vault_uid, peer.id, "core"))
        throw ops::Refused("opaque_already_held", name + " is offered to server '" + peer.name + "' as an opaque copy "
                                                         "already, or held there as one");
    const auto legacy = vh::db::query::vault::RemoteAttach::legacyContent(vaultId);
    if (legacy.any())
        throw ops::Refused("legacy_content",
                           fmt::format("{} still holds content in a legacy format ({} file(s) and {} recovery blob(s) in "
                                       "gcm0, {} plaintext file(s)): an opaque copy holds only VHF1 ciphertext, so the "
                                       "format conversion finishes first (vh vault format status {})",
                                       name, legacy.gcm0_files, legacy.gcm0_blobs, legacy.plain_files, vaultId));
    if (vh::db::query::mirror::OpaqueChain::bucketOnlyFiles(vaultId))
        throw ops::Refused(std::string(chain::kBucketOnlyFiles),
                           "files of " + name + " may be in its bucket only (sync strategy cache, or hybrid with something "
                                               "stored in the cloud): an opaque copy is published from the files this "
                                               "server holds, so store everything on disk or use the strategy sync or "
                                               "mirror first");
    checkPeer(peer);
}

bool heldOnPeer(const vh::crypto::id::ObjectUid& vaultUid, const uint32_t peerId) {
    return opaque_offer_detail::L::open(vaultUid, peerId, "core").has_value();
}

void refuseIfLinked(const uint32_t vaultId, const std::string& what) {
    if (!opaque_offer_detail::L::anyOpenAsCore(vaultId)) return;
    throw ops::Refused("opaque_link_exists",
                       fmt::format("vault {} is offered to a linked server as an opaque copy, or held there as one: {} "
                                   "would move the role of its key owner, which an opaque copy doesn't follow yet "
                                   "(vh mirror opaque info {})",
                                   vaultId, what, vaultId));
}

OpaqueLink offerVault(const uint32_t vaultId, const vh::peer::Record& peer, const std::optional<uint32_t> retention,
                      const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace opaque_offer_detail;
    if (retention && (*retention < 1 || *retention > wire::kMaxRetention))
        throw ops::Invalid(fmt::format("retention is 1 to {} manifest generations", wire::kMaxRetention));
    checkVault(vaultId, peer);
    const auto facts = vh::db::query::mirror::MirrorStart::facts(vaultId);
    if (!facts) throw ops::NotFound("no vault with ID " + std::to_string(vaultId));
    OpaqueLink l;
    l.link_uid = vh::crypto::id::toUuid(vh::crypto::id::newObjectUid());
    l.side = "core";
    l.peer_id = peer.id;
    l.vault_uid = facts->vault_uid;
    l.vault_id = vaultId;
    l.display_name = displayNameOf(facts->name);
    l.size_bytes = facts->live_bytes + facts->trashed_bytes;
    l.retention = retention.value_or(defaultRetention());
    l.retention_override = retention.has_value();
    l.owner_node_id = vh::db::query::device::Devices::nodeId();
    l.owner_key_fingerprint = ownFingerprint();
    l.state = "offered";
    l.notify = true;
    l.started_by = actorId;
    l.expires_at = expiresAt();
    OpaqueLink stored;
    try {
        stored = L::insert(l);
    } catch (const ops::Conflict&) {
        throw ops::Refused("opaque_already_held", "vault '" + facts->name + "' is offered to server '" + peer.name +
                                                      "' as an opaque copy already");
    }
    audit::record({.action = "opaque.mirror.offer", .actor_id = actorId, .actor = actorName, .vault_id = vaultId,
                   .details = {{"peer", peer.id}, {"node_id", peer.node_id}, {"side", "core"},
                               {"link_uid", stored.link_uid}, {"bytes", stored.size_bytes},
                               {"retention", stored.retention}, {"retention_override", stored.retention_override}}},
                  fmt::format("[opaque mirror] {} offered vault {} to linked server {} as an opaque copy (ciphertext "
                              "only; keep {} manifest generation(s))",
                              actorName.empty() ? std::string("the server") : actorName, vaultId, peerLabel(peer),
                              stored.retention));
    wake();
    return stored;
}

json offerPayload(const OpaqueLink& l) {
    json members{{"link_uid", l.link_uid},
                 {"vault_uid", vl::keykit::toBase32(l.vault_uid)},
                 {"display_name", l.display_name},
                 {"size_bytes", l.size_bytes},
                 {"retention", l.retention},
                 {"key_fingerprint", l.owner_key_fingerprint},
                 {"boundary", wire::kBoundary}};
    // The days this server asks the host to keep the copy once its link ends (Retention.hpp), as they stand now; only
    // to a host that knows the member.
    if (retention::supported(l.peer_id)) members["retain_days"] = retention::wireAsk(l);
    return wire::build(wire::kOffer, members);
}

OpaqueLink cancelOnCore(const OpaqueLink& link, const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace opaque_offer_detail;
    if (link.side != "core") throw ops::Invalid("that is an offer this server received: decline it instead");
    if (link.state == "linked")
        throw ops::Refused("opaque_copy_held", "the linked server holds this opaque copy already: end it instead (vh "
                                               "mirror opaque end " + std::to_string(link.id) +
                                               " --remove-copy | --keep-copy)");
    if (link.finished()) throw ops::Refused("opaque_offer_finished", "that offer is " + link.state + " already");
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        moved = L::transition(link.id, {"offered"},
                              {.to = "cancelled", .notify = true, .reason = "cancelled_by_core", .decided_by = actorId});
    }
    if (!moved) throw ops::Conflict("the offer moved on meanwhile");
    audit::record({.action = "opaque.mirror.cancel", .actor_id = actorId, .actor = actorName, .vault_id = link.vault_id,
                   .details = {{"peer", link.peer_id}, {"side", "core"}, {"link_uid", link.link_uid},
                               {"by", "this_server"}}},
                  fmt::format("[opaque mirror] {} cancelled the offer of vault {} to linked server {} as an opaque copy",
                              actorName, link.vault_id.value_or(0), link.peer_id));
    wake();
    return *moved;
}

// ---- the host -----------------------------------------------------------------------------------------------------------

std::optional<std::pair<std::string, std::string>> hostRefusal(const OpaqueLink& o, const vh::peer::Record& peer) {
    using namespace opaque_offer_detail;
    if (peer.revoked())
        return std::make_pair(std::string("peer_not_linked"), std::string("the server that offered it is unlinked"));
    // The owner's key is the one pinned when the servers were linked (the card bound into the pairing code): the stated
    // fingerprint must be of one of those, or the offer is refused.
    if (!isPinnedFingerprint(peer, o.owner_key_fingerprint))
        return std::make_pair(std::string("opaque_fingerprint_mismatch"),
                              "the key fingerprint the offer states is not of a key this server pinned for server '" +
                                  peer.name + "' when they were linked");
    if (const auto v = vh::db::query::mirror::MirrorStart::vaultWithUid(o.vault_uid); v && v != o.vault_id)
        return std::make_pair(std::string("opaque_vault_exists"),
                              "a vault on this server already has that vault's uid (vault " + std::to_string(*v) + ")");
    for (const auto& other : L::list("host", true))
        if (other.vault_uid == o.vault_uid && other.peer_id != peer.id)
            return std::make_pair(std::string("opaque_vault_exists"),
                                  "another linked server offered this server the same vault (offer " +
                                      std::to_string(other.id) + ")");
    struct statvfs st{};
    const auto where = vh::paths::getBackingPath();
    if (::statvfs(where.c_str(), &st) == 0) {
        const auto free = static_cast<uint64_t>(st.f_bavail) * static_cast<uint64_t>(st.f_frsize);
        const auto need = o.size_bytes + std::max<uint64_t>(kSpaceMarginFloor, o.size_bytes / 10);
        if (free < need)
            return std::make_pair(std::string("opaque_no_space"),
                                  fmt::format("the copy needs about {} bytes (its {} bytes and a margin) and the volume "
                                              "this server keeps vaults on has {} free",
                                              need, o.size_bytes, free));
    }
    return std::nullopt;
}

OpaqueLink accept(const OpaqueLink& offer, const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace opaque_offer_detail;
    if (offer.side != "host" || offer.state != "pending")
        throw ops::Refused("opaque_offer_not_pending", "that offer is " + offer.state + ", not waiting for an answer");
    std::optional<OpaqueLink> moved;
    vh::vault::opaque::Record record;
    {
        std::scoped_lock lock(stepMutex());
        const auto now = L::byId(offer.id);
        if (!now || now->state != "pending") throw ops::Conflict("the offer moved on meanwhile");
        const auto peer = vh::db::query::peer::Peers::byId(now->peer_id);
        if (!peer) throw ops::Refused("peer_not_linked", "the server that offered it is no longer linked");
        if (const auto refusal = hostRefusal(*now, *peer)) throw ops::Refused(refusal->first, refusal->second);
        try {
            // The key owner is the peer row's node id (the link the offer arrived on), never what a payload said, and
            // the fingerprint the one checked against that row's pinned keys just now.
            record = vh::vault::opaque::create({.display_name = now->display_name,
                                                .vault_uid = now->vault_uid,
                                                .owner = {.node_id = peer->node_id,
                                                          .key_fingerprint = now->owner_key_fingerprint},
                                                // The owner's number, as the offer carried it; the store keeps the
                                                // smaller of it and this node's ceiling.
                                                .retention = now->retention});
        } catch (const vh::vault::opaque::Rejected& e) {
            throw ops::Refused("opaque_vault_exists", e.what());
        }
        moved = L::transition(now->id, {"pending"},
                              {.to = "linked", .notify = true, .decided_by = actorId, .vault_id = record.vault_id});
        // The owner's ask as the offer carried it goes with the copy (Retention.hpp).
        if (moved) vh::db::query::mirror::OpaqueRetention::setOwnerAsk(record.vault_id, now->retain_days);
    }
    if (!moved) throw ops::Conflict("the offer moved on meanwhile");
    audit::record({.action = "opaque.mirror.accept", .actor_id = actorId, .actor = actorName,
                   .vault_id = record.vault_id,
                   .details = {{"peer", offer.peer_id}, {"side", "host"}, {"link_uid", offer.link_uid},
                               {"owner_node_id", record.owner.node_id}, {"retention", offer.retention}}},
                  fmt::format("[opaque mirror] {} accepted linked server {}'s offer: vault {} is hosted here as an "
                              "opaque copy (ciphertext only, no usable keys)",
                              actorName, record.owner.node_id, record.vault_id));
    wake();
    return *moved;
}

OpaqueLink decline(const OpaqueLink& offer, const std::optional<uint32_t> actorId, const std::string& actorName) {
    using namespace opaque_offer_detail;
    if (offer.side != "host" || offer.state != "pending")
        throw ops::Refused("opaque_offer_not_pending", "that offer is " + offer.state + ": it can't be declined now");
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        moved = L::transition(offer.id, {"pending"},
                              {.to = "declined", .notify = true, .reason = "declined", .decided_by = actorId});
    }
    if (!moved) throw ops::Conflict("the offer moved on meanwhile");
    audit::record({.action = "opaque.mirror.decline", .actor_id = actorId, .actor = actorName,
                   .details = {{"peer", offer.peer_id}, {"side", "host"}, {"link_uid", offer.link_uid}}},
                  fmt::format("[opaque mirror] {} declined linked server {}'s offer of an opaque copy", actorName,
                              offer.peer_id));
    wake();
    return *moved;
}

// ---- the wire -----------------------------------------------------------------------------------------------------------

json offerReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_offer_detail;
    const auto& p = wire::parse(wire::kOffer, payload);
    const auto linkUid = p.at("link_uid").get<std::string>();
    if (const auto existing = L::byUid(linkUid, "host")) {
        if (existing->peer_id != from.id) throw ops::Invalid("that link id is another server's");
        return wire::reply(wire::kOffer, {{"link_uid", existing->link_uid}, {"state", existing->state}});
    }
    OpaqueLink o;
    o.link_uid = linkUid;
    o.side = "host";
    o.peer_id = from.id;
    o.vault_uid = *vl::keykit::fromBase32(p.at("vault_uid").get<std::string>());
    o.display_name = p.at("display_name").get<std::string>();
    o.size_bytes = p.at("size_bytes").get<uint64_t>();
    o.retention = p.at("retention").get<uint32_t>();
    // The owner's ask for the copy once its link ends (Retention.hpp): recorded, shown, applied once accepted.
    if (const auto days = p.value("retain_days", uint32_t{0}); days > 0) o.retain_days = days;
    // Who owns the keys: the server on the other end of this link, by its row. The payload names no owner.
    o.owner_node_id = from.node_id;
    o.owner_key_fingerprint = p.at("key_fingerprint").get<std::string>();
    o.expires_at = expiresAt();
    o.state = "pending";

    std::scoped_lock lock(stepMutex());
    if (p.at("boundary").get<std::string>() != wire::kBoundary) {
        o.state = "declined";
        o.reason = "opaque_boundary_unknown";
        o.detail = "the offer states a boundary this server doesn't know: " + p.at("boundary").get<std::string>();
    } else if (const auto earlier = L::open(o.vault_uid, from.id, "host")) {
        // The same server offering the same vault again: a pending offer gives way; a held copy declines it.
        if (earlier->state == "pending") {
            (void)L::transition(earlier->id, {"pending"}, {.to = "cancelled", .notify = false, .reason = "superseded"});
        } else {
            o.state = "declined";
            o.reason = "opaque_already_held";
            o.detail = "this server holds that vault as an opaque copy already";
        }
    }
    if (o.state == "pending")
        if (const auto refusal = hostRefusal(o, from)) {
            o.state = "declined";
            o.reason = refusal->first;
            o.detail = refusal->second;
        }
    // Never accepted on its own: a super admin here decides, whatever the keyed mirror's accept-every-vault says.
    o.notify = o.state != "pending";
    const auto stored = L::insert(o);
    audit::record({.action = "opaque.mirror.offer", .outcome = audit::Outcome::Info,
                   .details = {{"peer", from.id}, {"node_id", from.node_id}, {"side", "host"},
                               {"link_uid", stored.link_uid}, {"bytes", stored.size_bytes},
                               {"retention", stored.retention}, {"state", stored.state},
                               {"reason", stored.reason ? json(*stored.reason) : json(nullptr)}}},
                  fmt::format("[opaque mirror] linked server {} offered this server an opaque copy of one of its vaults "
                              "({} bytes): {}",
                              peerLabel(from), stored.size_bytes,
                              stored.state == "pending" ? std::string("waiting for a super admin here")
                                                        : "declined (" + stored.reason.value_or("") + ")"));
    wake();
    return wire::reply(wire::kOffer, {{"link_uid", stored.link_uid}, {"state", stored.state}});
}

json answerReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_offer_detail;
    const auto& p = wire::parse(wire::kAnswer, payload);
    const auto found = L::byUid(p.at("link_uid").get<std::string>(), "core");
    const auto decision = p.at("decision").get<std::string>();
    if (decision != "accepted" && decision != "declined") throw ops::Invalid("decision is accepted or declined");
    // An acceptance of an offer this server cancelled meanwhile (a cancel that crossed it), or no longer has: refused,
    // typed, so the host removes the empty copy it just created (Teardown.hpp withdrawnOnHost). A row that was ever
    // linked answers its state as before (a retried answer).
    if (decision == "accepted" && (!found || (found->peer_id == from.id && !found->linked_at &&
                                              found->state != "offered" && found->state != "linked")))
        throw ops::Refused(std::string(kOfferWithdrawn), "this server withdrew that offer before it was accepted: "
                                                         "remove the copy");
    if (!found || found->peer_id != from.id) throw ops::NotFound("no such offer");
    std::optional<OpaqueLink> moved;
    {
        std::scoped_lock lock(stepMutex());
        if (decision == "accepted")
            moved = L::transition(found->id, {"offered"}, {.to = "linked", .notify = false});
        else
            moved = L::transition(found->id, {"offered"},
                                  {.to = "declined", .notify = false, .reason = p.value("reason", std::string("declined"))});
    }
    if (moved)
        audit::record({.action = decision == "accepted" ? "opaque.mirror.linked" : "opaque.mirror.decline",
                       .outcome = audit::Outcome::Info, .vault_id = moved->vault_id,
                       .details = {{"peer", from.id}, {"node_id", from.node_id}, {"side", "core"},
                                   {"link_uid", moved->link_uid},
                                   {"reason", moved->reason ? json(*moved->reason) : json(nullptr)}}},
                      fmt::format("[opaque mirror] linked server {} {} the opaque copy of vault {}", peerLabel(from),
                                  decision == "accepted" ? "accepted" : "declined", moved->vault_id.value_or(0)));
    if (moved && moved->state == "linked") PublishService::instance()->linksChanged();   // its first publish
    const auto now = moved ? *moved : *L::byId(found->id);
    return wire::reply(wire::kAnswer, {{"state", now.state}});
}

json cancelReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_offer_detail;
    const auto& p = wire::parse(wire::kCancel, payload);
    const auto linkUid = p.at("link_uid").get<std::string>();
    const auto why = p.value("reason", std::string("cancelled"));
    std::scoped_lock lock(stepMutex());
    auto row = L::byUid(linkUid, "host");
    if (!row || row->peer_id != from.id) row = L::byUid(linkUid, "core");
    if (!row || row->peer_id != from.id) throw ops::NotFound("no such offer");
    if (*vl::keykit::fromBase32(p.at("vault_uid").get<std::string>()) != row->vault_uid)
        throw ops::Invalid("the cancel names another vault than the offer");
    if (row->state != "offered" && row->state != "pending")
        return wire::reply(wire::kCancel, {{"cancelled", false}, {"state", row->state}});
    const auto to = why == "offer_expired" ? std::string("expired") : std::string("cancelled");
    const auto moved = L::transition(row->id, {"offered", "pending"},
                                     {.to = to, .notify = false, .reason = "peer_" + why.substr(0, 40)});
    if (!moved) return wire::reply(wire::kCancel, {{"cancelled", false}, {"state", L::byId(row->id)->state}});
    audit::record({.action = "opaque.mirror.cancel", .outcome = audit::Outcome::Info, .vault_id = moved->vault_id,
                   .details = {{"peer", from.id}, {"node_id", from.node_id}, {"side", moved->side},
                               {"link_uid", moved->link_uid}, {"reason", why}, {"by", "peer"}}},
                  fmt::format("[opaque mirror] linked server {} ended an opaque copy offer before it was accepted ({})",
                              peerLabel(from), why));
    wake();
    return wire::reply(wire::kCancel, {{"cancelled", true}, {"state", moved->state}});
}

// ---- the service --------------------------------------------------------------------------------------------------------

Offers& Offers::instance() {
    static Offers offers;
    return offers;
}

void Offers::resetForTesting() {
    std::scoped_lock lock(mutex_);
    retryAt_.clear();
}

void Offers::tick() {
    using namespace opaque_offer_detail;
    // Unlinked meanwhile (#554 slice G1, Teardown.hpp endUnlinked): every open row ends here, nothing can be told.
    // Offers are cancelled; the core's linked copies end and are no longer published to; an ending one ends with the
    // host never told; the host's linked copies are closed and kept for its operator. Queued notices are dropped.
    std::set<uint32_t> revoked;
    for (const auto& l : L::openOfUnlinkedPeers()) {
        revoked.insert(l.peer_id);
        try {
            endUnlinked(l);
        } catch (const std::exception& e) {
            log::Registry::sync()->warn("[OpaqueOffers] Opaque copy {} of an unlinked server: {}", l.id, e.what());
        }
    }
    for (const auto& l : L::withWork()) {
        if (!l.notify) continue;
        const auto peer = vh::db::query::peer::Peers::byId(l.peer_id);
        if (!peer || peer->revoked()) revoked.insert(l.peer_id);
    }
    for (const auto p : revoked) (void)L::dropNotices(p);
    for (const auto& l : L::expire())
        log::Registry::sync()->info("[OpaqueOffers] The opaque copy offer {} ({} side) expired unanswered", l.id, l.side);
    (void)L::sweepFinished(std::chrono::duration_cast<std::chrono::seconds>(kFinishedKept));
    for (const auto& l : L::withWork()) {
        {
            std::scoped_lock lock(mutex_);
            if (const auto it = retryAt_.find(l.id); it != retryAt_.end() && SteadyClock::now() < it->second) continue;
        }
        try {
            step(l);
        } catch (const std::exception& e) {
            L::noteAttempt(l.id, e.what());
            log::Registry::sync()->warn("[OpaqueOffers] Opaque copy offer {} ({}): {}", l.id, l.state, e.what());
            std::scoped_lock lock(mutex_);
            retryAt_[l.id] = SteadyClock::now() + kRetryAfter;
        }
    }
    // Retention (Retention.hpp): the owner's ask to each holder that was not told it (or whose report is old), and on
    // the holder the sweeper, at most once a minute.
    try {
        retention::tellAsks();
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueOffers] Opaque copy retention asks not sent: {}", e.what());
    }
    try {
        retention::sweepIfDue();
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueOffers] Opaque copy retention sweep: {}", e.what());
    }
    // Re-binds this server asked for and does not know the outcome of (Rebind.hpp, step 7): settled by asking the
    // holder once its link is up.
    try {
        (void)rebind::settle();
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[OpaqueOffers] Opaque copy re-binds not settled: {}", e.what());
    }
}

void Offers::step(const OpaqueLink& l) {
    using namespace opaque_offer_detail;
    if (!l.notify) return;   // waiting for the other server or a person
    const auto t = wire::transport();
    if (!t.request || !t.upSince || !t.upSince(l.peer_id)) return;   // the link is down: nothing sent, nothing counted
    const auto peer = vh::db::query::peer::Peers::byId(l.peer_id);
    if (!peer || peer->revoked()) return;

    const auto ask = [&](const std::string_view command, const json& payload) -> std::optional<json> {
        auto answer = wire::request(l.peer_id, command, payload, std::chrono::seconds(15));
        if (!ok(answer)) {
            L::noteAttempt(l.id, std::string(command) + ": " + errorOf(answer));
            std::scoped_lock lock(mutex_);
            retryAt_[l.id] = SteadyClock::now() + kRetryAfter;
        }
        return answer;
    };

    if (l.side == "core" && l.state == "offered") {
        const auto payload = offerPayload(l);
        const auto a = ask(wire::kOffer, payload);
        if (ok(a)) {
            (void)L::told(l.id, "offered");   // the decision follows as peer.opaque.answer
            if (payload.contains("retain_days"))
                L::recordTold(l.id, payload.at("retain_days").get<uint32_t>(), std::nullopt);
        } else if (a && finalOfferRefusal(codeOf(*a))) {
            (void)L::transition(l.id, {"offered"},
                                {.to = "failed", .notify = false, .reason = codeOf(*a), .detail = errorOf(a)});
            audit::record({.action = "opaque.mirror.offer", .outcome = audit::Outcome::Failure, .vault_id = l.vault_id,
                           .details = {{"peer", l.peer_id}, {"side", "core"}, {"link_uid", l.link_uid},
                                       {"reason", codeOf(*a)}}},
                          fmt::format("[opaque mirror] linked server {} refused the opaque copy offer of vault {}: {}",
                                      peerLabel(*peer), l.vault_id.value_or(0), errorOf(a)),
                          spdlog::level::warn);
        }
        return;
    }
    if (l.side == "host" && (l.state == "linked" || l.state == "declined")) {
        json answer{{"link_uid", l.link_uid}, {"decision", l.state == "linked" ? "accepted" : "declined"}};
        if (l.state == "declined") answer["reason"] = l.reason.value_or("declined");
        const auto a = ask(wire::kAnswer, answer);
        if (ok(a) || (a && codeOf(*a) == "not_found")) (void)L::told(l.id, l.state);
        // The core had cancelled the offer as this server accepted it: the copy just created goes (Teardown.hpp).
        else if (a && l.state == "linked" && codeOf(*a) == kOfferWithdrawn) withdrawnOnHost(l);
        return;
    }
    if (l.side == "core" && l.state == "ending") {   // the owner ended the copy (Teardown.hpp)
        const auto a = ask(wire::kEnd, endPayload(l));
        if (ok(a)) endTold(l, dataOf(*a).value("copy", std::string(kCopyMissing)), retention::reportFrom(dataOf(*a)));
        else if (a && codeOf(*a) == "not_found") endTold(l, std::string(kCopyMissing));   // no such copy there
        return;
    }
    if (l.side == "host" && l.state == "removed") {   // this server's operator removed it: the owner is told
        const auto a = ask(wire::kRemoved, wire::build(wire::kRemoved, {{"link_uid", l.link_uid},
                                                                        {"vault_uid", vl::keykit::toBase32(l.vault_uid)}}));
        if (ok(a) || (a && codeOf(*a) == "not_found")) (void)L::told(l.id, l.state);
        return;
    }
    if (l.state == "cancelled" || l.state == "expired") {
        json cancel{{"link_uid", l.link_uid}, {"vault_uid", vl::keykit::toBase32(l.vault_uid)}};
        cancel["reason"] = l.state == "expired" ? std::string("offer_expired") : l.reason.value_or("cancelled");
        const auto a = ask(wire::kCancel, cancel);
        if (ok(a) || (a && codeOf(*a) == "not_found")) (void)L::told(l.id, l.state);
    }
}

}
