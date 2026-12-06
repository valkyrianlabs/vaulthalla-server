#include "protocols/ws/handler/PeerPolicy.hpp"

#include "ops/Error.hpp"
#include "ops/PeerPolicy.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

namespace vh::protocols::ws::handler {

namespace {

const ops::Actor& peerPolicyActorOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return session->user;
}

std::string peerPolicyRef(const json& payload) {
    if (!payload.is_object() || !payload.contains("peer") || !payload.at("peer").is_string())
        throw ops::Invalid("peer is required (a string: its number, node id, name or key)");
    return payload.at("peer").get<std::string>();
}

std::optional<ops::roles::Ref> peerPolicyRole(const json& payload) {
    if (!payload.contains("role")) throw ops::Invalid("role is required: a vault role's id or name, or null for none");
    const auto& role = payload.at("role");
    if (role.is_number_unsigned()) return role.get<unsigned int>();
    if (role.is_string()) return role.get<std::string>();
    if (!role.is_null()) throw ops::Invalid("role is a vault role's id or name, or null for none");
    return std::nullopt;
}

}

json PeerPolicy::get(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"policy", ops::peer_policy::toJson(ops::peer_policy::get(peerPolicyActorOf(session), peerPolicyRef(payload)))}};
}

json PeerPolicy::set(const json& payload, const std::shared_ptr<Session>& session) {
    const auto& actor = peerPolicyActorOf(session);
    const auto ref = peerPolicyRef(payload);
    return {{"policy", ops::peer_policy::toJson(ops::peer_policy::set(actor, ref, peerPolicyRole(payload)))}};
}

json PeerPolicy::setAccount(const json& payload, const std::shared_ptr<Session>& session) {
    const auto ref = peerPolicyRef(payload);
    ops::peer_policy::setAccountRole(peerPolicyActorOf(session), ref, payload.at("vault_id").get<uint32_t>(),
                                    payload.at("account_id").get<uint32_t>(),
                                    payload.at("account_created").get<std::time_t>(), peerPolicyRole(payload));
    return {{"updated", true}};
}

}
