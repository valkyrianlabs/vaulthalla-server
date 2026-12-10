#pragma once

#include "protocols/ws/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>

// ws mirror.opaque.* and peer.opaque.* (#554 slice B+C; ops/OpaqueMirrors.hpp, mirror/opaque/Offer.hpp). Management
// (mirror.opaque.offer, .cancel, .get, .list, .pending, .accept, .decline, .sync, .end, .remove, .orphans, .retain,
// .retain_default, .retain_default.set) on a signed-in
// person's session or a full-access device's; the wire set (peer.opaque.offer, .answer, .cancel; .objects, .generations,
// .delete, .retention; .end, .removed; .verifier, .orphans, .claim, .claim.end, .claim.envelopes, .rebind, .rebind.state) only on a linked server's Peer session
// (Router::classifyCommand, isPeerWireCommand), every message checked against mirror/opaque/Wire.hpp's allowlist.
namespace vh::protocols::ws::handler {

using json = nlohmann::json;

struct OpaqueMirrors {
    static json offer(const json& payload, const std::shared_ptr<Session>& session);
    static json cancel(const json& payload, const std::shared_ptr<Session>& session);
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json list(const std::shared_ptr<Session>& session);
    static json pending(const std::shared_ptr<Session>& session);
    static json accept(const json& payload, const std::shared_ptr<Session>& session);
    static json decline(const json& payload, const std::shared_ptr<Session>& session);
    static json sync(const json& payload, const std::shared_ptr<Session>& session);
    // Ending a copy (#554 slice G1): the owner ends it (remove_copy required), the host's operator removes it.
    static json end(const json& payload, const std::shared_ptr<Session>& session);
    static json remove(const json& payload, const std::shared_ptr<Session>& session);
    // #554: the orphaned copies a linked server shows this one (peer: as ops::peers names one).
    static json orphans(const json& payload, const std::shared_ptr<Session>& session);
    // #554 retention (mirror/opaque/Retention.hpp): one copy's (link), and a linked server's settings (peer).
    static json retain(const json& payload, const std::shared_ptr<Session>& session);
    static json retainDefault(const json& payload, const std::shared_ptr<Session>& session);
    static json retainDefaultSet(const json& payload, const std::shared_ptr<Session>& session);

    // A linked server's session.
    static json offerWire(const json& payload, const std::shared_ptr<Session>& session);
    static json answerWire(const json& payload, const std::shared_ptr<Session>& session);
    static json cancelWire(const json& payload, const std::shared_ptr<Session>& session);
    // The publisher's instructions (#554 slice E; mirror/opaque/Hosted.hpp).
    static json objectsWire(const json& payload, const std::shared_ptr<Session>& session);
    static json generationsWire(const json& payload, const std::shared_ptr<Session>& session);
    static json deleteWire(const json& payload, const std::shared_ptr<Session>& session);
    static json retentionWire(const json& payload, const std::shared_ptr<Session>& session);
    static json endWire(const json& payload, const std::shared_ptr<Session>& session);
    static json removedWire(const json& payload, const std::shared_ptr<Session>& session);
    // Claiming an orphaned copy over the link (#554; mirror/opaque/Orphans.hpp, Hosted.hpp).
    static json verifierWire(const json& payload, const std::shared_ptr<Session>& session);
    static json orphansWire(const json& payload, const std::shared_ptr<Session>& session);
    static json claimWire(const json& payload, const std::shared_ptr<Session>& session);
    static json claimEndWire(const json& payload, const std::shared_ptr<Session>& session);
    // A kit alone claims (#554; ClaimEnvelope.hpp): the copy's claim envelopes, released before any proof.
    static json claimEnvelopesWire(const json& payload, const std::shared_ptr<Session>& session);
    // Keeping the holder as the claimant's copy (#554; mirror/opaque/Rebind.hpp).
    static json rebindWire(const json& payload, const std::shared_ptr<Session>& session);
    static json rebindStateWire(const json& payload, const std::shared_ptr<Session>& session);
};

}
