#include "mirror/opaque/Rebind.hpp"

#include "audit/Trail.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/peer/Peer.hpp"
#include "db/query/vault/Opaque.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/Chain.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>
#include <pqxx/pqxx>

#include <ctime>
#include <stdexcept>
#include <mutex>
#include <set>
#include <utility>

namespace vh::mirror::opaque::rebind {

namespace opaque_rebind_detail {

namespace store = vh::vault::opaque;
using L = db::query::mirror::OpaqueLinks;
using R = db::query::mirror::OpaqueRebinds;

std::mutex& faultMutex() {
    static std::mutex m;
    return m;
}
std::function<void(std::string_view)>& faultHook() {
    static std::function<void(std::string_view)> h;
    return h;
}

// The holder: one re-bind (or state question) at a time, and the link uids it answered `unknown` for, which it never
// takes afterwards (in memory: a restart also drops every claim, without which no re-bind is taken).
struct Holder {
    std::mutex mutex;
    std::set<std::string> fenced;
};
Holder& holder() {
    static Holder h;
    return h;
}

// The claimant: intents a recovery here is still finishing.
struct Finishing {
    std::mutex mutex;
    std::set<std::string> uids;
};
Finishing& finishing() {
    static Finishing f;
    return f;
}
bool inFlight(const std::string& linkUid) {
    auto& f = finishing();
    std::scoped_lock lock(f.mutex);
    return f.uids.contains(linkUid);
}

Outcome notKept(const std::string& linkUid, const std::string& reason, const std::string& detail) {
    return {.state = "not_kept", .link_id = std::nullopt, .link_uid = linkUid, .reason = reason, .detail = detail};
}

// The intent and its seeded chain go: the vault stays a local vault here.
Outcome abandon(const db::query::mirror::OpaqueRebind& row, const std::string& reason, const std::string& detail) {
    const auto vaultId = R::abandon(row.id);
    if (vaultId && *vaultId) (void)chain::forget(**vaultId);
    log::Registry::sync()->info("[opaque] The re-bind of linked server {}'s copy {} as vault {}'s opaque copy was not "
                                "taken ({}): the vault stays here without that copy",
                                row.peer_id, row.copy, row.vault_id ? std::to_string(*row.vault_id) : "-", reason);
    return notKept(row.link_uid, reason, detail);
}

// The holder took it: the intent becomes the linked core row and its publish record, in one transaction.
Outcome complete(const db::query::mirror::OpaqueRebind& row) {
    const auto link = R::complete(row.id, db::query::device::Devices::nodeId(), ownFingerprint(),
                                  [](pqxx::transaction_base&) { fault("complete"); });
    if (!link) return notKept(row.link_uid, "rebind_unknown", "the re-bind was settled meanwhile");
    if (const auto service = PublishService::active()) service->linksChanged();
    vh::audit::record({.action = "opaque.mirror.rebound", .outcome = audit::Outcome::Success,
                       .actor = "linked server " + std::to_string(row.peer_id), .vault_id = row.vault_id,
                       .details = {{"link", link->id}, {"peer_id", row.peer_id}, {"copy", row.copy},
                                   {"generation", row.head_generation}}},
                      fmt::format("[opaque] linked server {}'s copy {} is now vault {}'s opaque copy (link {}), "
                                  "continuing from generation {}",
                                  row.peer_id, row.copy, row.vault_id ? std::to_string(*row.vault_id) : "-", link->id,
                                  row.head_generation),
                      spdlog::level::info);
    return {.state = "linked", .link_id = link->id, .link_uid = row.link_uid, .reason = std::nullopt,
            .detail = std::nullopt};
}

// The holder's word on a link uid: its host row's state for this server, or `unknown` (then final there).
std::string stateOn(const vh::peer::Record& holder, const std::string& linkUid) {
    const auto a = orphans::request(holder, wire::kRebindState, {{"link_uid", linkUid}});
    return a.at("state").get<std::string>();
}

Outcome settleWith(const db::query::mirror::OpaqueRebind& row, const std::string& state, const std::string& why = {}) {
    if (state == "unknown")
        return abandon(row, "rebind_not_taken",
                       "the server holding the copy did not take the re-bind" + (why.empty() ? "" : " (" + why + ")") +
                           "; it keeps the copy as an orphan");
    return complete(row);
}

}

namespace ord = opaque_rebind_detail;

InFlight::InFlight(std::string linkUid) : linkUid_(std::move(linkUid)) {
    auto& f = ord::finishing();
    std::scoped_lock lock(f.mutex);
    f.uids.insert(linkUid_);
}

InFlight::~InFlight() {
    auto& f = ord::finishing();
    std::scoped_lock lock(f.mutex);
    f.uids.erase(linkUid_);
}

void setFaultForTesting(std::function<void(std::string_view)> hook) {
    std::scoped_lock lock(ord::faultMutex());
    ord::faultHook() = std::move(hook);
}

void fault(const std::string_view point) {
    std::function<void(std::string_view)> h;
    {
        std::scoped_lock lock(ord::faultMutex());
        h = ord::faultHook();
    }
    if (h) h(point);
}

void resetForTesting() {
    std::scoped_lock lock(ord::holder().mutex);
    ord::holder().fenced.clear();
}

void record(pqxx::transaction_base& txn, const Intent& intent, const Seed& seed) {
    if (!intent.vault_id) throw std::logic_error("a re-bind is recorded for a restored vault");
    db::query::mirror::OpaqueChain::seed(txn, *intent.vault_id, seed.generation, seed.root, seed.hash, seed.parent_hash,
                                         seed.objects);
    ord::R::insert(txn, intent);
}

Outcome finish(const vh::peer::Record& holder, const std::string& linkUid, const std::string& claim,
               const std::vector<std::string>& tokens, const std::string& keyFingerprint) {
    const auto row = ord::R::byUid(linkUid);
    if (!row) return ord::notKept(linkUid, "rebind_unknown", "no re-bind of that link is recorded here");
    std::string first;
    try {
        fault("before_rebind");
        (void)orphans::request(holder, wire::kRebind,
                               {{"claim", claim},
                                {"link_uid", linkUid},
                                {"tokens", tokens},
                                {"key_fingerprint", keyFingerprint},
                                {"retention", row->retention}});
        fault("after_rebind");
        return ord::complete(*row);
    } catch (const std::exception& e) {
        first = e.what();
        log::Registry::sync()->warn("[opaque] The re-bind of linked server {}'s copy {} did not complete at once ({}); "
                                    "asking that server what became of it",
                                    row->peer_id, row->copy, first);
    }
    // Whatever went wrong (a refusal, no answer, an answer lost, this side failing after it), the holder says what
    // became of it, definitively.
    try {
        return ord::settleWith(*row, ord::stateOn(holder, linkUid), first);
    } catch (const std::exception& e) {
        ord::R::noteAttempt(row->id, first + "; " + e.what());
        log::Registry::sync()->warn("[opaque] The re-bind of linked server {}'s copy {} is not settled yet ({}); it is "
                                    "settled once that server can be asked",
                                    row->peer_id, row->copy, e.what());
        return {.state = "pending", .link_id = std::nullopt, .link_uid = linkUid, .reason = "rebind_unsettled",
                .detail = first};
    }
}

std::size_t settle() {
    std::size_t settled = 0;
    for (const auto& row : ord::R::all()) {
        if (ord::inFlight(row.link_uid)) continue;   // its recovery is still finishing it
        try {
            const auto peer = vh::db::query::peer::Peers::byId(row.peer_id);
            if (!peer || peer->revoked()) {
                // Unlinked: the holder closes a linked copy of an unlinked server itself (endUnlinked).
                (void)ord::abandon(row, "unlinked", "the server holding the copy was unlinked before the re-bind was "
                                                    "settled");
                ++settled;
                continue;
            }
            const auto t = wire::transport();
            if (!t.upSince || !t.upSince(row.peer_id)) continue;
            if (!t.supports || !t.supports(row.peer_id, vh::peer::kFeatureOpaqueKeepCopy)) continue;
            (void)ord::settleWith(row, ord::stateOn(*peer, row.link_uid));
            ++settled;
        } catch (const std::exception& e) {
            ord::R::noteAttempt(row.id, e.what());
            log::Registry::sync()->debug("[opaque] re-bind {} not settled yet: {}", row.id, e.what());
        }
    }
    return settled;
}

// ---- the holder

json rebindReceived(const vh::peer::Record& from, const json& payload) {
    const auto& p = wire::parse(wire::kRebind, payload);
    if (!orphans::mayShare(from))
        throw ops::Refused(std::string(orphans::kNotShared),
                           "this server does not let that server share vaults with it any more");
    const auto linkUid = p.at("link_uid").get<std::string>();
    const auto claim = p.at("claim").get<std::string>();
    const auto fingerprint = p.at("key_fingerprint").get<std::string>();
    const auto retention = p.at("retention").get<uint32_t>();
    auto& h = ord::holder();
    std::scoped_lock lock(h.mutex);
    if (h.fenced.contains(linkUid))
        throw ops::Refused(std::string(kAbandoned), "this server already answered that it did not take that re-bind");
    if (const auto row = ord::L::byUid(linkUid, "host")) {
        if (row->peer_id != from.id) throw ops::NotFound("no such re-bind here");
        // Asked again (an answer lost): the same answer.
        uint64_t head = 0;
        if (row->vault_id) {
            try {
                head = ord::store::record(*row->vault_id).head.value_or(0);
            } catch (const ops::NotFound&) {
                head = 0;   // removed since: its row says so
            }
        }
        return wire::reply(wire::kRebind, {{"state", row->state}, {"generation", head}});
    }
    const auto copy = orphans::claimedCopy(from.id, claim);
    if (!copy)
        throw ops::Refused(std::string(orphans::kClaimEnded),
                           "that claim is not open here any more (it ended or idled out): nothing was re-bound");
    // The token a second time, in the same claim: compared and budgeted as a claim's.
    orphans::verifyPresentation(from, *copy, p.at("tokens"));
    if (!isPinnedFingerprint(from, fingerprint))
        throw ops::Refused("opaque_fingerprint_mismatch",
                           "the key fingerprint is not one of that server's pinned attestation keys: nothing was "
                           "re-bound");
    const auto record = ord::store::record(*copy);
    const auto usage = db::query::vault::Opaque::usage(*copy);
    std::vector<uint32_t> settledRows;
    db::Transactions::exec("opaque::rebind", [&](pqxx::work& txn) {
        const auto closed = db::query::vault::Opaque::lockClosed(txn, *copy);
        if (!closed || !*closed) throw ops::Refused("opaque_copy_in_use", "the copy is no orphan any more");
        for (const auto& row : ord::L::hostRowsLocked(txn, *copy))
            if (row.state == "linked" || row.state == "pending")
                throw ops::Refused("opaque_copy_in_use", "the copy is linked again: nothing was re-bound");
        settledRows = ord::L::settleRebound(txn, *copy);
        if (!db::query::vault::Opaque::rebind(txn, *copy, from.node_id, fingerprint, retention))
            throw ops::Refused("opaque_copy_in_use", "the copy is no orphan any more");
        db::query::mirror::OpaqueLink l;
        l.link_uid = linkUid;
        l.side = "host";
        l.peer_id = from.id;
        l.vault_uid = record.vault_uid;
        l.vault_id = *copy;
        l.display_name = record.display_name;
        l.size_bytes = usage.object_bytes + usage.manifest_bytes;
        l.retention = retention;
        l.owner_node_id = from.node_id;
        l.owner_key_fingerprint = fingerprint;
        l.state = "linked";
        l.expires_at = std::time(nullptr);
        (void)ord::L::insert(txn, l);
        fault("holder_database");
    });
    orphans::endClaim(claim);
    vh::audit::record({.action = "opaque.claim.rebound", .outcome = audit::Outcome::Success,
                       .actor = "linked server " + std::to_string(from.id), .vault_id = *copy,
                       .details = {{"peer_id", from.id}, {"links_settled", settledRows}}},
                      fmt::format("[opaque] opaque vault {} was re-bound to linked server {}, which proved its key and "
                                  "restored it: that server owns it now and publishes to it",
                                  *copy, from.id),
                      spdlog::level::info);
    fault("holder_after_commit");
    return wire::reply(wire::kRebind, {{"state", "linked"}, {"generation", record.head.value_or(0)}});
}

json rebindStateReceived(const vh::peer::Record& from, const json& payload) {
    const auto& p = wire::parse(wire::kRebindState, payload);
    const auto linkUid = p.at("link_uid").get<std::string>();
    auto& h = ord::holder();
    std::scoped_lock lock(h.mutex);
    if (const auto row = ord::L::byUid(linkUid, "host"); row && row->peer_id == from.id)
        return wire::reply(wire::kRebindState, {{"state", row->state}});
    // Not taken, and from now on never taken.
    h.fenced.insert(linkUid);
    return wire::reply(wire::kRebindState, {{"state", "unknown"}});
}

}
