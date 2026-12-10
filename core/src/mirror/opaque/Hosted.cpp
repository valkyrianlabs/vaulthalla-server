#include "mirror/opaque/Hosted.hpp"

#include "log/Registry.hpp"
#include "mirror/opaque/ClaimEnvelope.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Retention.hpp"
#include "mirror/opaque/Wire.hpp"
#include "ops/Error.hpp"
#include "vault/opaque/Store.hpp"

#include <vl/keykit/uid.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace vh::mirror::opaque {

namespace opaque_hosted_detail {

namespace store = vh::vault::opaque;

constexpr const char* kNotYours = "no opaque copy with that uid is held here for this server";

store::ObjectId idOf(const json& v) { return *vl::keykit::fromBase32(v.get<std::string>()); }


// The opaque vault the caller owns, or the one not_found every other case gets.
store::Record ownedBy(const vh::peer::Record& from, const json& payload) {
    const auto record = store::find(idOf(payload.at("vault_uid")));
    // A closed copy (its link ended, #554 slice G1) serves nobody: the same answer as no copy at all.
    if (!record || record->closed() || record->owner.node_id != from.node_id) throw ops::NotFound(kNotYours);
    if (!isPinnedFingerprint(from, record->owner.key_fingerprint)) {
        log::Registry::sync()->warn("[OpaqueHosted] vault {}: refused linked server {}: its pinned attestation keys are "
                                    "not the key owner's",
                                    record->vault_id, from.id);
        throw ops::NotFound(kNotYours);
    }
    return *record;
}

// Who reads: the key owner, or a linked server whose claim of this (orphaned) copy was verified (Orphans.hpp). A claim
// reads the copy as it is held, closed included; nothing else is opened to it.
struct Reader {
    store::Record record;
    bool claim{false};
};
Reader readerOf(const vh::peer::Record& from, const json& payload) {
    const auto uid = idOf(payload.at("vault_uid"));
    if (const auto claimed = orphans::claimReader(from.id, uid)) {
        const auto record = store::find(uid);
        if (record && record->vault_id == *claimed) return {*record, true};
    }
    return {ownedBy(from, payload), false};
}

// The holder's retention report (Retention.hpp) added to an answer for the key owner `from`, when its hello names
// opaque_retention.
void withReport(json& out, const vh::peer::Record& from, const uint32_t vaultId) {
    if (!retention::supported(from.id)) return;
    try {
        out.update(retention::reportOf(retention::policyOf(vaultId)));
    } catch (const ops::NotFound&) {
    }
}

// A store call, its refusals re-said without local ids.
template <class F>
auto carried(F&& f) -> decltype(f()) {
    try {
        return f();
    } catch (const store::GenerationRefused& e) {
        throw ops::Refused(e.code, "the manifest generation does not follow the head held here");
    } catch (const ops::Refused& e) {
        if (e.code == store::kOwnerMismatch || e.code == store::kClosed) throw ops::NotFound(kNotYours);
        if (e.code == store::kBusy) throw ops::Refused(e.code, "the opaque copy is being dumped here: try again later");
        throw ops::Refused(e.code, "the opaque copy refused the instruction");
    } catch (const ops::NotFound&) {
        throw ops::NotFound(kNotYours);
    }
}

}

json objectsReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_hosted_detail;
    const auto& p = wire::parse(wire::kObjects, payload);
    const auto [record, claim] = readerOf(from, p);
    if (p.contains("after_seq") != p.contains("after_id"))
        throw ops::Invalid("peer.opaque.objects: after_seq and after_id go together");
    std::optional<store::ObjectCursor> after;
    if (p.contains("after_seq")) after = store::ObjectCursor{p.at("after_seq").get<uint64_t>(), idOf(p.at("after_id"))};
    const auto limit = static_cast<uint32_t>(
        std::clamp<uint64_t>(p.value("limit", uint64_t{wire::kMaxListEntries}), 1, wire::kMaxListEntries));
    const auto page = carried([&, &record = record, claim = claim] {
        return claim ? store::objectsPageForClaim(record.vault_id, after, limit)
                     : store::listObjects(record.vault_id, from.node_id, after, limit);
    });
    json objects = json::array();
    for (const auto& o : page.objects) {
        json e{{"id", vl::keykit::toBase32(o.id)}, {"seq", o.seq}, {"size", o.size}, {"hash", o.hash}};
        if (o.generation) e["generation"] = *o.generation;
        objects.push_back(std::move(e));
    }
    json out{{"objects", std::move(objects)}};
    if (page.next) {
        out["next_seq"] = page.next->seq;
        out["next_id"] = vl::keykit::toBase32(page.next->id);
    }
    return wire::reply(wire::kObjects, out);
}

json generationsReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_hosted_detail;
    const auto& p = wire::parse(wire::kGenerations, payload);
    const auto [record, claim] = readerOf(from, p);
    const auto list = carried([&, &record = record, claim = claim] {
        return claim ? store::generations(record.vault_id) : store::listGenerations(record.vault_id, from.node_id);
    });
    json gens = json::array();
    // Retention is at most 1000 generations, the list's bound: the newest ones when a lowered ceiling has not pruned yet.
    const auto skip = list.size() > wire::kMaxListEntries ? list.size() - wire::kMaxListEntries : 0;
    for (std::size_t i = skip; i < list.size(); ++i) {
        const auto& g = list[i];
        json e{{"generation", g.generation}, {"hash", g.hash}, {"size", g.size}};
        if (g.parent_hash) e["parent_hash"] = *g.parent_hash;
        gens.push_back(std::move(e));
    }
    const auto fresh = store::record(record.vault_id);
    json out{{"generations", std::move(gens)},
             {"retention", fresh.retention.owner},
             {"effective", fresh.retention.effective}};
    // What this server will do with the copy once its link ends (Retention.hpp), to its key owner on every delivery,
    // when its hello names opaque_retention; never to a claimant.
    if (!claim) withReport(out, from, record.vault_id);
    return wire::reply(wire::kGenerations, out);
}

json deleteReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_hosted_detail;
    const auto& p = wire::parse(wire::kDelete, payload);
    const auto record = ownedBy(from, p);
    std::vector<store::ObjectId> ids;
    for (const auto& id : p.at("ids")) ids.push_back(idOf(id));
    const auto result = carried([&] { return store::applyDeletion(record.vault_id, from.node_id, ids); });
    return wire::reply(wire::kDelete, {{"deleted", result.deleted.size()}, {"unknown", result.unknown.size()}});
}

json retentionReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_hosted_detail;
    const auto& p = wire::parse(wire::kRetention, payload);
    if (!p.contains("retention") && !p.contains("retain_days"))
        throw ops::Invalid("peer.opaque.retention: retention or retain_days is required");
    const auto record = ownedBy(from, p);
    store::Retention r = record.retention;
    if (p.contains("retention")) {
        const auto keep = p.at("retention").get<uint32_t>();
        r = carried([&] { return store::setRetention(record.vault_id, from.node_id, keep); });
    }
    // The owner's ask for the copy once its link ends (Retention.hpp): recorded on the copy.
    if (p.contains("retain_days")) retention::askReceived(record.vault_id, p.at("retain_days").get<uint32_t>());
    json out{{"retention", r.owner}, {"effective", r.effective}};
    withReport(out, from, record.vault_id);
    return wire::reply(wire::kRetention, out);
}

json verifierReceived(const vh::peer::Record& from, const json& payload) {
    using namespace opaque_hosted_detail;
    const auto& p = wire::parse(wire::kVerifier, payload);
    const auto record = ownedBy(from, p);
    // The verifier is bound to this server's attestation key as the key owner pinned it (ClaimToken.hpp): taken only
    // when that is this server's current key. Otherwise the owner's pin is stale (this server's key changed since the
    // pair was made): refused, and the verifier and envelopes held so far are dropped, since the owner replaced them
    // (a retired key version's verifier must not keep proving the vault).
    const auto& bound = p.at("holder_key_fingerprint").get_ref<const std::string&>();
    if (bound != ownFingerprint()) {
        carried([&] { store::clearClaimVerifier(record.vault_id, from.node_id); });
        log::Registry::sync()->warn("[OpaqueHosted] vault {}: refused the claim verifier of linked server {}: it is "
                                    "bound to an attestation key that is not this server's current one",
                                    record.vault_id, from.id);
        throw ops::Refused(std::string(orphans::kKeyStale),
                           "the claim verifier is bound to an attestation key of this server that is not its current "
                           "one (the key this server's pin holds for it is stale): it was not recorded, and the copy "
                           "can't be claimed over the link until it is bound to this server's current key");
    }
    // The claim envelopes (ClaimEnvelope.hpp), checked as this server can check them: each a claim envelope by its
    // authenticated prefix's structure (purpose, suite, class, length). It can't open them; the claimant does.
    std::vector<std::vector<uint8_t>> envelopes;
    if (p.contains("envelopes"))
        for (const auto& e : p.at("envelopes")) {
            const auto bytes = claim::envelopeFromHex(e.get_ref<const std::string&>());
            try {
                (void)claim::inspectEnvelope(bytes);
            } catch (const std::exception&) {
                throw ops::Invalid("peer.opaque.verifier: envelopes must hold claim envelopes");
            }
            envelopes.push_back(bytes);
        }
    carried([&] {
        store::setClaimVerifier(record.vault_id, from.node_id, p.at("verifier").get<std::string>(), bound, envelopes);
    });
    // Never the verifier or an envelope itself: the verifier is the hash of a secret only the vault's key holders can
    // derive, and the envelopes are for its recovery recipients.
    log::Registry::sync()->debug("[OpaqueHosted] vault {}: its key owner recorded a claim verifier ({} claim "
                                 "envelope(s))",
                                 record.vault_id, envelopes.size());
    return wire::reply(wire::kVerifier, {{"state", "recorded"}});
}

}
