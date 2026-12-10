#include "mirror/opaque/Orphans.hpp"

#include "audit/Trail.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/mirror/Start.hpp"
#include "db/query/peer/Peer.hpp"
#include "log/Registry.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/ClaimToken.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "peer/Links.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <fmt/format.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <utility>

namespace vh::mirror::opaque::orphans {

namespace opaque_orphans_detail {

namespace store = vh::vault::opaque;
using L = db::query::mirror::OpaqueLinks;

constexpr std::chrono::seconds kWireTimeout{30};
constexpr const char* kNoOrphan = "no orphaned copy with that number is held here";
constexpr const char* kNoVerifier =
    "that copy was published before claim verifiers existed, so it can't be claimed over the link; a super admin of "
    "the server that holds it can claim it in place (vh vault recover --from-held) or dump it for you (vh vault opaque "
    "dump)";

struct Budget {
    uint32_t failures{};
    std::time_t first{};
    std::time_t blocked_until{};
};

struct Claim {
    uint32_t peer_id{};
    uint32_t vault_id{};
    vh::crypto::id::ObjectUid vault_uid{};
    std::time_t last_used{};
};

struct State {
    std::mutex mutex;
    std::function<std::time_t()> clock;
    Limits limits{};
    std::map<uint32_t, Budget> perCopy;
    std::map<uint32_t, Budget> perPeer;
    std::map<std::string, Claim> claims;   // claim uid -> claim
};

State& state() {
    static State s;
    return s;
}

std::time_t nowLocked(const State& s) { return s.clock ? s.clock() : std::time(nullptr); }

// Claims unused for longer than the idle limit are over.
void expireLocked(State& s, const std::time_t now) {
    const auto idle = static_cast<std::time_t>(s.limits.idle.count());
    std::erase_if(s.claims, [&](const auto& kv) { return kv.second.last_used + idle <= now; });
}

bool blocked(const Budget& b, const std::time_t now) { return b.blocked_until > now; }

void fail(Budget& b, const std::time_t now, const uint32_t limit, const Limits& limits) {
    if (b.failures == 0 || now - b.first >= static_cast<std::time_t>(limits.window.count())) {
        b.failures = 0;
        b.first = now;
    }
    if (++b.failures >= limit) {
        b.blocked_until = now + static_cast<std::time_t>(limits.cool_down.count());
        b.failures = 0;
    }
}

void audit(const std::string& action, const audit::Outcome outcome, const uint32_t copy, const uint32_t peerId,
           const std::string& reason, const std::string& message) {
    vh::audit::record({.action = action, .outcome = outcome, .actor = "linked server " + std::to_string(peerId),
                       .vault_id = copy, .details = {{"peer_id", peerId}, {"reason", reason}}},
                      message, outcome == audit::Outcome::Success ? spdlog::level::info : spdlog::level::warn);
}

void requireShares(const vh::peer::Record& from) {
    if (!mayShare(from))
        throw ops::Refused(std::string(kNotShared),
                           "this server does not let that server share vaults with it, so it shows it no orphaned "
                           "copies: a super admin here turns it on with vh mirror accept-all <server> on");
}

bool linkOver(const uint32_t copy) {
    for (const auto& row : L::forVault(copy, "host"))
        if (row.state == "linked" || row.state == "pending") return false;
    return true;
}

std::string newClaimUid() { return vh::crypto::id::toUuid(vh::crypto::id::newObjectUid()); }

// The answer a claimant gets from a linked server, or the refusal it stands for.
json ask(const vh::peer::Record& holder, const std::string_view command, const json& payload) {
    const auto t = wire::transport();
    if (!t.upSince || !t.upSince(holder.id))
        throw ops::Refused("peer_link_down", "the link to that server is down: nothing can be asked of it");
    if (!t.supports || !t.supports(holder.id, vh::peer::kFeatureOpaqueClaim))
        throw ops::Refused("opaque_not_supported", "that server does not serve orphaned opaque copies (its Vaulthalla "
                                                   "is older): upgrade it first");
    const auto a = wire::request(holder.id, command, payload, kWireTimeout);
    if (!a) throw ops::Refused("host_unreachable", fmt::format("{}: no answer from that server", command));
    if (a->value("status", "") != "OK") {
        const auto code = a->contains("data") && a->at("data").is_object() ? a->at("data").value("code", "") : "";
        const auto error = a->value("error", code);
        if (code.empty() || code == "not_found") throw ops::NotFound(error.empty() ? std::string(kNoOrphan) : error);
        throw ops::Refused(code, error);
    }
    const auto data = a->contains("data") && a->at("data").is_object() ? a->at("data") : json::object();
    try {
        return wire::parseReply(command, data);
    } catch (const ops::Invalid& e) {
        throw ops::Refused("host_unreachable", std::string("that server answered out of protocol: ") + e.what());
    }
}

}

namespace ood = opaque_orphans_detail;

bool mayShare(const vh::peer::Record& peer) {
    if (peer.revoked()) return false;
    return db::query::mirror::MirrorStart::acceptVaults(peer.id).enabled;
}

bool claimedOverTheLink(const uint32_t copy) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    ood::expireLocked(s, ood::nowLocked(s));
    return std::ranges::any_of(s.claims, [&](const auto& kv) { return kv.second.vault_id == copy; });
}

bool isOrphan(const uint32_t copy) {
    std::optional<ood::store::Record> record;
    try {
        record = ood::store::record(copy);
    } catch (const ops::NotFound&) {
        return false;
    }
    if (!record->closed() || !ood::linkOver(copy)) return false;
    if (ood::store::claimingInPlace(copy)) return false;
    return !claimedOverTheLink(copy);
}

bool discardIfOrphan(const uint32_t copy, const std::function<void()>& discard) {
    std::optional<ood::store::Record> record;
    try {
        record = ood::store::record(copy);
    } catch (const ops::NotFound&) {
        return false;
    }
    if (!record->closed() || !ood::linkOver(copy) || ood::store::claimingInPlace(copy)) return false;
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    ood::expireLocked(s, ood::nowLocked(s));
    if (std::ranges::any_of(s.claims, [&](const auto& kv) { return kv.second.vault_id == copy; })) return false;
    discard();
    return true;
}

std::vector<Orphan> list() {
    std::vector<Orphan> out;
    for (const auto& r : ood::store::readouts()) {
        if (!r.closed_at || !isOrphan(r.vault_id)) continue;
        out.push_back({.copy = r.vault_id,
                       .display_name = r.display_name,
                       .size_bytes = r.storage_bytes,
                       .objects = r.object_count,
                       .generations = ood::store::generations(r.vault_id).size(),
                       .owner_node_id = r.owner.node_id,
                       .claimable = ood::store::claimVerifier(r.vault_id).has_value()});
        out.back().kit_claimable = out.back().claimable && ood::store::claimEnvelopeCount(r.vault_id) > 0;
        if (out.back().claimable) out.back().holder_key_fingerprint = ood::store::claimHolderFingerprint(r.vault_id);
        try {
            out.back().discard_at = retention::policyOf(r.vault_id).discard_at;
        } catch (const ops::NotFound&) {
        }
    }
    std::ranges::sort(out, {}, &Orphan::copy);
    return out;
}

json toJson(const Orphan& o) {
    return {{"copy", o.copy},
            {"display_name", o.display_name},
            {"size_bytes", o.size_bytes},
            {"objects", o.objects},
            {"generations", o.generations},
            {"owner_node_id", o.owner_node_id},
            {"claimable", o.claimable},
            {"kit_claimable", o.kit_claimable},
            {"discard_at", o.discard_at ? json(static_cast<int64_t>(*o.discard_at)) : json(nullptr)}};
}

json orphansReceived(const vh::peer::Record& from, const json& payload) {
    (void)wire::parse(wire::kOrphans, payload);
    ood::requireShares(from);
    auto all = list();
    if (all.size() > wire::kMaxListEntries) all.resize(wire::kMaxListEntries);
    // kit_claimable only to a server that knows the member (its hello names opaque_claim_kit): an older one would
    // refuse the whole answer for a member it does not know.
    const auto t = wire::transport();
    const bool kit = t.supports && t.supports(from.id, vh::peer::kFeatureOpaqueClaimKit);
    // discard_at likewise only to a server whose hello names opaque_retention, and only when there is a date.
    const bool dates = t.supports && t.supports(from.id, vh::peer::kFeatureOpaqueRetention);
    json orphans = json::array();
    for (const auto& o : all) {
        auto j = toJson(o);
        if (!kit) j.erase("kit_claimable");
        // What a claimant derives its token and opens an envelope with (only when it pinned that key for this server).
        if (o.holder_key_fingerprint) j["holder_key_fingerprint"] = *o.holder_key_fingerprint;
        if (!dates || !o.discard_at) j.erase("discard_at");
        orphans.push_back(std::move(j));
    }
    return wire::reply(wire::kOrphans, {{"orphans", std::move(orphans)}});
}

void verifyPresentation(const vh::peer::Record& from, const uint32_t copy, const json& tokens) {
    auto& s = ood::state();
    std::unique_lock lock(s.mutex);
    const auto now = ood::nowLocked(s);
    ood::expireLocked(s, now);
    auto& copyBudget = s.perCopy[copy];
    auto& peerBudget = s.perPeer[from.id];
    if (ood::blocked(copyBudget, now) || ood::blocked(peerBudget, now)) {
        const auto until = std::max(copyBudget.blocked_until, peerBudget.blocked_until);
        lock.unlock();
        ood::audit("opaque.claim.refused", audit::Outcome::Denied, copy, from.id, std::string(kCoolingDown),
                   fmt::format("[opaque] a claim of opaque vault {} by linked server {} was refused: too many wrong "
                               "attempts lately",
                               copy, from.id));
        throw ops::Refused(std::string(kCoolingDown),
                           fmt::format("too many wrong claim attempts lately: try again in {} s", until - now));
    }
    const auto verifier = ood::store::claimVerifier(copy);
    if (!verifier) {
        lock.unlock();
        ood::audit("opaque.claim.refused", audit::Outcome::Denied, copy, from.id, std::string(kUnverifiable),
                   fmt::format("[opaque] a claim of opaque vault {} by linked server {} was refused: the copy holds "
                               "no claim verifier",
                               copy, from.id));
        throw ops::Refused(std::string(kUnverifiable), ood::kNoVerifier);
    }
    // Every token compared, whatever the first gave: the time taken says nothing about which one (if any) matched.
    bool matched = false;
    for (const auto& t : tokens) matched = claim::matches(t.get_ref<const std::string&>(), *verifier) || matched;
    if (!matched) {
        ood::fail(copyBudget, now, s.limits.per_copy, s.limits);
        ood::fail(peerBudget, now, s.limits.per_peer, s.limits);
        lock.unlock();
        ood::audit("opaque.claim.refused", audit::Outcome::Denied, copy, from.id, std::string(kRefused),
                   fmt::format("[opaque] a claim of opaque vault {} by linked server {} was refused: no token proved "
                               "the vault's key",
                               copy, from.id));
        throw ops::Refused(std::string(kRefused), "no claim token proved the vault's key: nothing was released");
    }
}

std::optional<uint32_t> claimedCopy(const uint32_t peerId, const std::string& claimUid) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    const auto now = ood::nowLocked(s);
    ood::expireLocked(s, now);
    const auto it = s.claims.find(claimUid);
    if (it == s.claims.end() || it->second.peer_id != peerId) return std::nullopt;
    it->second.last_used = now;
    return it->second.vault_id;
}

void endClaim(const std::string& claimUid) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    s.claims.erase(claimUid);
}

json claimReceived(const vh::peer::Record& from, const json& payload) {
    const auto& p = wire::parse(wire::kClaim, payload);
    ood::requireShares(from);
    const auto copyNumber = p.at("copy").get<uint64_t>();
    if (copyNumber == 0 || copyNumber > UINT32_MAX) throw ops::NotFound(ood::kNoOrphan);
    const auto copy = static_cast<uint32_t>(copyNumber);
    // The same answer for a number that is no opaque vault, one that is not an orphan, and one being claimed in place.
    std::optional<ood::store::Record> record;
    try {
        record = ood::store::record(copy);
    } catch (const ops::NotFound&) {
        throw ops::NotFound(ood::kNoOrphan);
    }
    if (!record->closed() || !ood::linkOver(copy) || ood::store::claimingInPlace(copy)) throw ops::NotFound(ood::kNoOrphan);

    const auto otherClaim = [&](ood::State& st) {
        for (const auto& [uid, c] : st.claims)
            if (c.vault_id == copy && c.peer_id != from.id)
                throw ops::Refused(std::string(kBeingClaimed), "another claim of that copy is under way here");
    };
    auto& s = ood::state();
    {
        std::scoped_lock lock(s.mutex);
        ood::expireLocked(s, ood::nowLocked(s));
        otherClaim(s);
    }
    verifyPresentation(from, copy, p.at("tokens"));
    std::unique_lock lock(s.mutex);
    const auto now = ood::nowLocked(s);
    ood::expireLocked(s, now);
    otherClaim(s);
    // One claim per copy; the same server claiming again replaces its own.
    std::erase_if(s.claims, [&](const auto& kv) { return kv.second.vault_id == copy; });
    const auto uid = ood::newClaimUid();
    s.claims[uid] = ood::Claim{.peer_id = from.id, .vault_id = copy, .vault_uid = record->vault_uid, .last_used = now};
    const auto idle = static_cast<uint64_t>(s.limits.idle.count());
    lock.unlock();
    ood::audit("opaque.claim.granted", audit::Outcome::Success, copy, from.id, "verified",
               fmt::format("[opaque] linked server {} proved the key of opaque vault {}: its generations and objects "
                           "are served to it, read-only, for the claim",
                           from.id, copy));
    return wire::reply(wire::kClaim, {{"claim", uid},
                                      {"vault_uid", vl::keykit::toBase32(record->vault_uid)},
                                      {"idle_seconds", idle}});
}

json claimEndReceived(const vh::peer::Record& from, const json& payload) {
    const auto& p = wire::parse(wire::kClaimEnd, payload);
    const auto uid = p.at("claim").get<std::string>();
    auto& s = ood::state();
    std::optional<ood::Claim> ended;
    {
        std::scoped_lock lock(s.mutex);
        const auto it = s.claims.find(uid);
        if (it != s.claims.end() && it->second.peer_id == from.id) {
            ended = it->second;
            s.claims.erase(it);
        }
    }
    if (!ended) return wire::reply(wire::kClaimEnd, {{"state", "unknown"}});
    ood::audit("opaque.claim.ended", audit::Outcome::Info, ended->vault_id, from.id, "ended",
               fmt::format("[opaque] the claim of opaque vault {} by linked server {} ended", ended->vault_id, from.id));
    return wire::reply(wire::kClaimEnd, {{"state", "ended"}});
}

json claimEnvelopesReceived(const vh::peer::Record& from, const json& payload) {
    const auto& p = wire::parse(wire::kClaimEnvelopes, payload);
    ood::requireShares(from);
    const auto copyNumber = p.at("copy").get<uint64_t>();
    if (copyNumber == 0 || copyNumber > UINT32_MAX) throw ops::NotFound(ood::kNoOrphan);
    const auto copy = static_cast<uint32_t>(copyNumber);
    // The same answer as a claim's for a number that is no opaque vault, no orphan, or claimed in place.
    std::optional<ood::store::Record> record;
    try {
        record = ood::store::record(copy);
    } catch (const ops::NotFound&) {
        throw ops::NotFound(ood::kNoOrphan);
    }
    if (!record->closed() || !ood::linkOver(copy) || ood::store::claimingInPlace(copy)) throw ops::NotFound(ood::kNoOrphan);
    {
        auto& s = ood::state();
        std::scoped_lock lock(s.mutex);
        ood::expireLocked(s, ood::nowLocked(s));
        for (const auto& [uid, c] : s.claims)
            if (c.vault_id == copy && c.peer_id != from.id)
                throw ops::Refused(std::string(kBeingClaimed), "another claim of that copy is under way here");
    }
    auto envelopes = ood::store::claimEnvelopes(copy);
    if (envelopes.size() > wire::kMaxClaimEnvelopes) envelopes.resize(wire::kMaxClaimEnvelopes);
    json out = json::array();
    for (const auto& e : envelopes) out.push_back(claim::envelopeHex(e));
    // Ids and a count only: the envelopes are for the vault's recovery recipients, and say nothing to anyone else.
    vh::audit::record({.action = "opaque.claim.envelopes", .outcome = audit::Outcome::Info,
                       .actor = "linked server " + std::to_string(from.id), .vault_id = copy,
                       .details = {{"peer_id", from.id}, {"envelopes", envelopes.size()}}},
                      fmt::format("[opaque] linked server {} was handed the {} claim envelope(s) of opaque vault {} "
                                  "(released before a proof: only the vault's recovery recipients can open them)",
                                  from.id, envelopes.size(), copy),
                      spdlog::level::info);
    return wire::reply(wire::kClaimEnvelopes, {{"envelopes", std::move(out)}});
}

std::optional<uint32_t> claimReader(const uint32_t peerId, const vh::crypto::id::ObjectUid& vaultUid) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    const auto now = ood::nowLocked(s);
    ood::expireLocked(s, now);
    for (auto& [uid, c] : s.claims)
        if (c.peer_id == peerId && c.vault_uid == vaultUid) {
            c.last_used = now;
            return c.vault_id;
        }
    return std::nullopt;
}

void setClockForTesting(std::function<std::time_t()> clock) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    s.clock = std::move(clock);
}

void setLimitsForTesting(const Limits& limits) {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    s.limits = limits;
}

void resetForTesting() {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    s.limits = Limits{};
    s.perCopy.clear();
    s.perPeer.clear();
    s.claims.clear();
}

Limits limits() {
    auto& s = ood::state();
    std::scoped_lock lock(s.mutex);
    return s.limits;
}

json request(const vh::peer::Record& holder, const std::string_view command, const json& payload) {
    return ood::ask(holder, command, payload);
}

Granted claimOn(const vh::peer::Record& holder, const uint32_t copy, const std::vector<std::string>& tokens) {
    const auto a = ood::ask(holder, wire::kClaim, {{"copy", copy}, {"tokens", tokens}});
    return {.claim = a.at("claim").get<std::string>(),
            .vault_uid = *vl::keykit::fromBase32(a.at("vault_uid").get<std::string>()),
            .idle_seconds = a.at("idle_seconds").get<uint64_t>()};
}

void endClaimOn(const vh::peer::Record& holder, const std::string& claim) noexcept {
    try {
        (void)ood::ask(holder, wire::kClaimEnd, {{"claim", claim}});
    } catch (const std::exception& e) {
        log::Registry::sync()->debug("[opaque] the claim on linked server {} was not ended there ({}); it expires",
                                     holder.id, e.what());
    }
}

std::vector<std::vector<uint8_t>> envelopesOn(const vh::peer::Record& holder, const uint32_t copy) {
    const auto t = wire::transport();
    if (t.upSince && t.upSince(holder.id) && (!t.supports || !t.supports(holder.id, vh::peer::kFeatureOpaqueClaimKit)))
        throw ops::Refused("opaque_not_supported", "that server does not hand out claim envelopes (its Vaulthalla is "
                                                   "older), so a recovery kit alone can't claim its copies");
    const auto a = ood::ask(holder, wire::kClaimEnvelopes, {{"copy", copy}});
    std::vector<std::vector<uint8_t>> out;
    for (const auto& e : a.at("envelopes")) out.push_back(claim::envelopeFromHex(e.get_ref<const std::string&>()));
    return out;
}

std::vector<Orphan> listOn(const vh::peer::Record& holder) {
    const auto a = ood::ask(holder, wire::kOrphans, json::object());
    std::vector<Orphan> out;
    for (const auto& o : a.at("orphans")) {
        out.push_back({.copy = static_cast<uint32_t>(std::min<uint64_t>(o.at("copy").get<uint64_t>(), UINT32_MAX)),
                       .display_name = o.at("display_name").get<std::string>(),
                       .size_bytes = o.at("size_bytes").get<uint64_t>(),
                       .objects = o.at("objects").get<uint64_t>(),
                       .generations = o.at("generations").get<uint64_t>(),
                       .owner_node_id = o.at("owner_node_id").get<std::string>(),
                       .claimable = o.at("claimable").get<bool>(),
                       .kit_claimable = o.value("kit_claimable", false)});
        if (o.contains("holder_key_fingerprint"))
            out.back().holder_key_fingerprint = o.at("holder_key_fingerprint").get<std::string>();
        if (o.contains("discard_at")) out.back().discard_at = static_cast<std::time_t>(o.at("discard_at").get<int64_t>());
    }
    return out;
}

claim::Fingerprint boundFingerprintOn(const vh::peer::Record& holder, const uint32_t copy) {
    const auto all = listOn(holder);
    const auto it = std::ranges::find(all, copy, &Orphan::copy);
    if (it == all.end()) throw ops::NotFound(ood::kNoOrphan);
    const auto bytes = it->holder_key_fingerprint ? claim::fingerprintBytes(*it->holder_key_fingerprint) : std::nullopt;
    if (!it->claimable || !bytes) throw ops::Refused(std::string(kUnverifiable), ood::kNoVerifier);
    // Only a key this server pinned for that server when the pair was made: a holder can't state another holder's key
    // (a copy's proof, or an envelope, made for that other server) as its own.
    if (!isPinnedFingerprint(holder, *it->holder_key_fingerprint))
        throw ops::Refused(std::string(kKeyUnpinned),
                           "this copy's proof is bound to an identity key this server has not pinned for that server: "
                           "nothing was presented; the claim in place on the server holding it remains (vh vault "
                           "recover --from-held there)");
    return *bytes;
}

}
