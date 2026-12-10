#include "protocols/ws/handler/OpaqueMirrors.hpp"

#include "db/query/peer/Peer.hpp"
#include "mirror/opaque/Hosted.hpp"
#include "mirror/opaque/Offer.hpp"
#include "mirror/opaque/Orphans.hpp"
#include "mirror/opaque/Rebind.hpp"
#include "mirror/opaque/Teardown.hpp"
#include "ops/Error.hpp"
#include "ops/OpaqueMirrors.hpp"
#include "ops/Peers.hpp"
#include "mirror/opaque/Retention.hpp"
#include "peer/Peer.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

#include <limits>

namespace vh::protocols::ws::handler {

namespace ws_opaque_mirrors_detail {

namespace om = ::vh::ops::opaque_mirrors;

const ops::Actor& actorOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return session->user;
}

std::optional<uint32_t> optionalId(const json& payload, const char* key, const uint64_t max) {
    if (!payload.is_object() || !payload.contains(key) || payload.at(key).is_null()) return std::nullopt;
    const auto& v = payload.at(key);
    if (v.is_number_unsigned() && v.get<uint64_t>() >= 1 && v.get<uint64_t>() <= max)
        return static_cast<uint32_t>(v.get<uint64_t>());
    if (v.is_number_integer() && v.get<int64_t>() >= 1 && static_cast<uint64_t>(v.get<int64_t>()) <= max)
        return static_cast<uint32_t>(v.get<int64_t>());
    throw ops::Invalid(std::string(key) + " must be a positive integer of at most " + std::to_string(max));
}

uint32_t requiredId(const json& payload, const char* key) {
    const auto id = optionalId(payload, key, std::numeric_limits<int32_t>::max());
    if (!id) throw ops::Invalid(std::string(key) + " is required");
    return *id;
}

std::string requiredText(const json& payload, const char* key) {
    if (!payload.is_object() || !payload.contains(key) || !payload.at(key).is_string())
        throw ops::Invalid(std::string(key) + " is required (a string)");
    return payload.at(key).get<std::string>();
}

// The row's reference: its number here or its link uid.
std::string linkRef(const json& payload) {
    if (!payload.is_object() || !payload.contains("link")) throw ops::Invalid("link is required");
    const auto& v = payload.at("link");
    if (v.is_string()) return v.get<std::string>();
    if (v.is_number_integer() && v.get<int64_t>() >= 1) return std::to_string(v.get<int64_t>());
    throw ops::Invalid("link is the row's number or its link uid");
}

json links(const std::vector<om::OpaqueLink>& list) {
    json out = json::array();
    for (const auto& l : list) out.push_back(om::toJson(l));
    return out;
}

// The linked server on the other end of this Peer session (the router admits nothing else here).
vh::peer::Record peerOf(const std::shared_ptr<Session>& session) {
    const auto& principal = session ? session->peerPrincipal() : nullptr;
    if (!principal || principal->peer_id == 0) throw ops::Denied("not a linked server's session");
    const auto row = db::query::peer::Peers::byId(principal->peer_id);
    if (!row || row->revoked()) throw ops::Refused("peer_revoked", "this link is unlinked");
    return *row;
}

}

json OpaqueMirrors::offer(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    om::OfferRequest req{.vault_id = requiredId(payload, "vault_id"), .peer = requiredText(payload, "peer"),
                         .retention = optionalId(payload, "retention", 1000)};
    return {{"link", om::toJson(om::offer(actorOf(session), req))}};
}

json OpaqueMirrors::cancel(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"link", om::toJson(om::cancel(actorOf(session), linkRef(payload)))}};
}

json OpaqueMirrors::get(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"links", links(om::status(actorOf(session), requiredId(payload, "vault_id")))}};
}

json OpaqueMirrors::list(const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"links", links(om::list(actorOf(session)))}};
}

json OpaqueMirrors::pending(const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"offers", links(om::pending(actorOf(session)))}};
}

json OpaqueMirrors::accept(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"link", om::toJson(om::accept(actorOf(session), linkRef(payload)))}};
}

json OpaqueMirrors::decline(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"link", om::toJson(om::decline(actorOf(session), linkRef(payload)))}};
}

json OpaqueMirrors::sync(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"link", om::toJson(om::sync(actorOf(session), linkRef(payload), true))}};
}

json OpaqueMirrors::end(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    if (!payload.is_object() || !payload.contains("remove_copy") || !payload.at("remove_copy").is_boolean())
        throw ops::Invalid("remove_copy is required: true removes the copy the other server holds, false keeps it there");
    return {{"link", om::toJson(om::end(actorOf(session), linkRef(payload), payload.at("remove_copy").get<bool>()))}};
}

json OpaqueMirrors::remove(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    return {{"link", om::toJson(om::remove(actorOf(session), linkRef(payload)))}};
}

json OpaqueMirrors::orphans(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    json out = json::array();
    for (const auto& o : om::orphans(actorOf(session), requiredText(payload, "peer")))
        out.push_back(vh::mirror::opaque::orphans::toJson(o));
    return {{"orphans", std::move(out)}};
}

json OpaqueMirrors::retain(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    const auto change = vh::mirror::opaque::retention::changeFrom(payload);
    return {{"link", om::toJson(om::retain(actorOf(session), linkRef(payload), change))}};
}

json OpaqueMirrors::retainDefault(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    const auto peerRef = requiredText(payload, "peer");
    const auto settings = om::retainDefault(actorOf(session), peerRef);
    return {{"settings", om::toJson(settings, ::vh::ops::peers::resolveRef(peerRef))}};
}

json OpaqueMirrors::retainDefaultSet(const json& payload, const std::shared_ptr<Session>& session) {
    using namespace ws_opaque_mirrors_detail;
    const auto peerRef = requiredText(payload, "peer");
    const auto change = vh::mirror::opaque::retention::changeFrom(payload);
    const auto settings = om::setRetainDefault(actorOf(session), peerRef, change);
    return {{"settings", om::toJson(settings, ::vh::ops::peers::resolveRef(peerRef))}};
}

json OpaqueMirrors::offerWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::offerReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::answerWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::answerReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::cancelWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::cancelReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::objectsWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::objectsReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::generationsWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::generationsReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::deleteWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::deleteReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::retentionWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::retentionReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::endWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::endReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::removedWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::removedReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::verifierWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::verifierReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::orphansWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::orphans::orphansReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::claimWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::orphans::claimReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::claimEndWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::orphans::claimEndReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::claimEnvelopesWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::orphans::claimEnvelopesReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::rebindWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::rebind::rebindReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

json OpaqueMirrors::rebindStateWire(const json& payload, const std::shared_ptr<Session>& session) {
    return vh::mirror::opaque::rebind::rebindStateReceived(ws_opaque_mirrors_detail::peerOf(session), payload);
}

}
