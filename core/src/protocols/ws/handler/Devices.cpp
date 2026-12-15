#include "protocols/ws/handler/Devices.hpp"

#include "device/Crypto.hpp"
#include "device/Peer.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "ops/BackupGrants.hpp"
#include "ops/Devices.hpp"
#include "ops/Error.hpp"
#include "protocols/device/Endpoints.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/ws/Session.hpp"
#include "config/Registry.hpp"

#include <cstdint>
#include <ctime>
#include <optional>

#include <nlohmann/json.hpp>

namespace vh::protocols::ws::handler {

namespace {

namespace devices = ::vh::ops::devices;

// The connection's device identity. Only the device listener has one; the router never routes device.pair.* or the
// device-only commands elsewhere, but a handler must not trust that.
const vh::device::Peer& peerOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->devicePeer())
        throw ops::Refused("device_unknown", "this command is only answered on the device listener");
    return *session->devicePeer();
}

const ops::Actor& actorOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return session->user;
}

std::string requiredString(const json& payload, const char* key) {
    if (!payload.is_object() || !payload.contains(key) || !payload.at(key).is_string())
        throw ops::Invalid(std::string(key) + " is required (a string)");
    return payload.at(key).get<std::string>();
}

std::vector<uint8_t> requiredBase64(const json& payload, const char* key) {
    const auto decoded = vh::device::crypto::fromBase64(requiredString(payload, key));
    if (!decoded || decoded->empty()) throw ops::Invalid(std::string(key) + " must be standard base64 (with padding)");
    return *decoded;
}

// The calling device's connection on its own session; null on a console session.
const vh::device::Peer* selfOf(const std::shared_ptr<Session>& session) {
    return session && session->isDeviceSession() && session->devicePeer() ? session->devicePeer().get() : nullptr;
}

uint32_t requiredGrantId(const json& payload) {
    if (!payload.is_object() || !payload.contains("grant_id") || !payload.at("grant_id").is_number_integer() ||
        payload.at("grant_id").get<int64_t>() < 1 || payload.at("grant_id").get<int64_t>() > 0x7fffffffLL)
        throw ops::Invalid("grant_id is required (a positive integer)");
    return payload.at("grant_id").get<uint32_t>();
}

std::vector<uint32_t> requiredVaultIds(const json& payload) {
    if (!payload.is_object() || !payload.contains("vault_ids") || !payload.at("vault_ids").is_array())
        throw ops::Invalid("vault_ids is required (an array of vault IDs)");
    std::vector<uint32_t> out;
    for (const auto& v : payload.at("vault_ids")) {
        if (!v.is_number_integer() || v.get<int64_t>() < 1 || v.get<int64_t>() > 0x7fffffffLL)
            throw ops::Invalid("vault_ids must hold positive integer vault IDs");
        out.push_back(v.get<uint32_t>());
    }
    return out;
}

// The account a payload names (user_id), if any.
std::optional<uint32_t> optionalUserId(const json& payload) {
    if (!payload.is_object() || !payload.contains("user_id") || payload.at("user_id").is_null()) return std::nullopt;
    if (!payload.at("user_id").is_number_integer() || payload.at("user_id").get<int64_t>() < 1 ||
        payload.at("user_id").get<int64_t>() > 0x7fffffffLL)
        throw ops::Invalid("user_id is a positive integer (an account's id)");
    return payload.at("user_id").get<uint32_t>();
}

json windowJson(const vh::device::PairingWindow& w) {
    const auto owner = identities::manager().user(w.owner_id);
    return {{"owner_id", w.owner_id},
            {"owner_name", owner ? json(owner->name()) : json(nullptr)},
            {"opened_by", w.opened_by},
            {"opened_at", static_cast<int64_t>(w.opened_at)},
            {"expires_at", static_cast<int64_t>(w.expires_at)}};
}

// The node's clock, so a client counts a window down without trusting its own.
int64_t serverTime() { return static_cast<int64_t>(std::time(nullptr)); }

json candidatesJson(const std::vector<protocols::device::endpoints::Candidate>& candidates) {
    json out = json::array();
    for (const auto& c : candidates) {
        json item{{"host", c.host}, {"port", c.port}, {"kind", protocols::device::endpoints::to_string(c.kind)},
                  {"source", c.source}};
        if (c.interface) item["interface"] = *c.interface;
        out.push_back(std::move(item));
    }
    return out;
}

// The §1.1 object; device.pairing.open leaves node_id out of it (it carries node_id beside it).
json endpointsJson(const protocols::device::endpoints::Advertisement& a) {
    return {{"port", a.port},
            {"remote", a.remote},
            {"listening", a.listening},
            {"generated_at", static_cast<int64_t>(a.generated_at)},
            {"candidates", candidatesJson(a.candidates)}};
}

json statusJson(const protocols::device::ListenerStatus& s) {
    return {{"enabled", s.enabled},
            {"remote", s.remote},
            {"port", s.port},
            {"listening", s.listening},
            {"address", s.listening ? json(s.address) : json(nullptr)},
            {"error", s.error ? json(*s.error) : json(nullptr)},
            {"server_spki_sha256", s.server_spki_sha256.empty() ? json(nullptr) : json(s.server_spki_sha256)},
            {"connections", s.connections}};
}

}

json Devices::pairRequest(const json& payload, const std::shared_ptr<Session>& session) {
    const auto receipt = devices::pairRequest(peerOf(session), {
        .name = requiredString(payload, "name"),
        .platform = requiredString(payload, "platform"),
        .app_version = payload.is_object() && payload.contains("app_version") && payload.at("app_version").is_string()
                           ? payload.at("app_version").get<std::string>() : std::string{},
        .commitment = requiredString(payload, "commitment"),
        .approval_key = payload.is_object() && payload.contains("approval_key") && !payload.at("approval_key").is_null()
                            ? std::optional(requiredString(payload, "approval_key"))
                            : std::nullopt,
        .scope = payload.is_object() && payload.contains("scope") && !payload.at("scope").is_null()
                     ? std::optional(requiredString(payload, "scope"))
                     : std::nullopt,
    });
    return {{"request_id", receipt.request_id},
            {"nonce_server", vh::device::crypto::toHex(receipt.nonce_server)},
            {"expires_at", static_cast<int64_t>(receipt.expires_at)}};
}

json Devices::pairConfirm(const json& payload, const std::shared_ptr<Session>& session) {
    const auto expires = devices::pairConfirm(peerOf(session), requiredString(payload, "request_id"),
                                              requiredString(payload, "nonce_device"));
    return {{"state", "pending"}, {"expires_at", static_cast<int64_t>(expires)}};
}

json Devices::pairStatus(const json& payload, const std::shared_ptr<Session>& session) {
    const auto status = devices::pairStatus(peerOf(session), requiredString(payload, "request_id"));
    json out{{"state", vh::device::to_string(status.state)}};
    if (status.node_id) out["node_id"] = *status.node_id;
    if (status.node_name) out["node_name"] = *status.node_name;
    if (status.device_id) out["device_id"] = *status.device_id;
    return out;
}

json Devices::identityRotate(const json& payload, const std::shared_ptr<Session>& session) {
    if (!payload.is_object() || !payload.contains("timestamp") || !payload.at("timestamp").is_number_integer())
        throw ops::Invalid("timestamp is required (integer Unix seconds)");
    const auto deviceId = devices::rotateIdentity(actorOf(session), peerOf(session),
                                                  requiredBase64(payload, "certificate"),
                                                  payload.at("timestamp").get<int64_t>(),
                                                  requiredBase64(payload, "signature"));
    return {{"device_id", deviceId}};
}

json Devices::serverIdentity(const std::shared_ptr<Session>& session) {
    const auto info = devices::serverIdentity(peerOf(session));
    return {{"spki_sha256", info.spki_sha256}};
}

json Devices::endpoints(const std::shared_ptr<Session>& session) {
    const auto info = devices::endpoints(peerOf(session));
    auto out = endpointsJson(info.advertisement);
    out["node_id"] = info.node_id;
    return out;
}

json Devices::pairingOpen(const std::shared_ptr<Session>& session) { return pairingOpen(json(nullptr), session); }

json Devices::pairingOpen(const json& payload, const std::shared_ptr<Session>& session) {
    const auto window = devices::openWindow(actorOf(session), optionalUserId(payload));
    // What the person types into Desktop: the listener's port, and whether another host can reach it at all; and
    // what the "Pair a device" link carries (node id, server pin, endpoints).
    const auto cfg = config::Registry::get().device_server;
    const auto bootstrap = devices::pairingBootstrap(actorOf(session));
    return {{"window", windowJson(window)},
            {"server_time", serverTime()},
            {"port", cfg.port},
            {"remote", cfg.remote},
            {"node_id", bootstrap.node_id},
            {"server_spki_sha256", bootstrap.server_spki_sha256.empty() ? json(nullptr)
                                                                        : json(bootstrap.server_spki_sha256)},
            {"endpoints", endpointsJson(bootstrap.endpoints)},
            {"may_pair_for_others", devices::mayPairForOthers(actorOf(session))}};
}

json Devices::pairingClose(const json& payload, const std::shared_ptr<Session>& session) {
    const bool any = payload.is_object() && payload.value("any", false);
    return {{"closed", devices::closeWindow(actorOf(session), any)}};
}

json Devices::pairingPending(const std::shared_ptr<Session>& session) {
    const auto list = devices::pending(actorOf(session));
    json requests = json::array();
    for (const auto& r : list.requests) {
        json entry{{"request_id", r.request_id},
                   {"owner_id", r.owner_id},
                   {"name", r.name},
                   {"platform", r.platform},
                   {"app_version", r.app_version},
                   {"source_ip", r.source_ip},
                   {"device_id", r.device_id},
                   {"code_choices", r.code_choices},
                   {"approval_key_present", r.approval_key_present},
                   {"via", r.relayed ? "relay" : "listener"},
                   {"created_at", static_cast<int64_t>(r.created_at)},
                   {"expires_at", static_cast<int64_t>(r.expires_at)}};
        // Scoped devices: only when the request asked (an old console never sees the member otherwise).
        if (r.requested_scope) entry["requested_scope"] = *r.requested_scope;
        requests.push_back(std::move(entry));
    }
    return {{"window", list.window ? windowJson(*list.window) : json(nullptr)}, {"requests", std::move(requests)},
            {"server_time", serverTime()}, {"may_pair_for_others", devices::mayPairForOthers(actorOf(session))}};
}

json Devices::pairingApprove(const json& payload, const std::shared_ptr<Session>& session) {
    const auto scope = payload.is_object() && payload.contains("scope") && !payload.at("scope").is_null()
                           ? std::optional(requiredString(payload, "scope"))
                           : std::nullopt;
    return {{"device", devices::approve(actorOf(session), requiredString(payload, "request_id"),
                                        requiredString(payload, "code"), scope, optionalUserId(payload))}};
}

json Devices::pairingDeny(const json& payload, const std::shared_ptr<Session>& session) {
    devices::deny(actorOf(session), requiredString(payload, "request_id"));
    return {{"denied", true}};
}

json Devices::list(const json& payload, const std::shared_ptr<Session>& session) {
    const bool all = payload.is_object() && payload.value("all", false);
    return {{"devices", devices::list(actorOf(session), all)}};
}

json Devices::scopeSet(const json& payload, const std::shared_ptr<Session>& session) {
    const auto* self = session && session->devicePeer() ? session->devicePeer().get() : nullptr;
    return {{"device", devices::setScope(actorOf(session), requiredString(payload, "device_id"),
                                         requiredString(payload, "scope"), self)}};
}

json Devices::rename(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"device", devices::rename(actorOf(session), requiredString(payload, "device_id"),
                                       requiredString(payload, "name"))}};
}

json Devices::revoke(const json& payload, const std::shared_ptr<Session>& session) {
    const auto* self = session && session->devicePeer() ? session->devicePeer().get() : nullptr;
    const auto device = devices::revoke(actorOf(session), requiredString(payload, "device_id"), self);
    // "Unpair this Mac": its own session ends too, once this reply has gone out.
    if (self && self->deviceRowId == device.id) session->closeAfterReply();
    return {{"device", device}};
}

// ---- key-backup grants

json Devices::backupGrantList(const std::shared_ptr<Session>& session) {
    json grants = json::array();
    for (const auto& g : ops::backup_grants::list(actorOf(session), selfOf(session)))
        grants.push_back(ops::backup_grants::toJson(g));
    return {{"grants", std::move(grants)}};
}

json Devices::backupGrantCreate(const json& payload, const std::shared_ptr<Session>& session) {
    const auto device = payload.is_object() && payload.contains("device_id") && !payload.at("device_id").is_null()
                            ? std::optional(requiredString(payload, "device_id"))
                            : std::nullopt;
    return {{"grant", ops::backup_grants::toJson(ops::backup_grants::create(
                          actorOf(session), selfOf(session), device, requiredVaultIds(payload)))}};
}

json Devices::backupGrantExtend(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"grant", ops::backup_grants::toJson(ops::backup_grants::extend(
                          actorOf(session), selfOf(session), requiredGrantId(payload), requiredVaultIds(payload)))}};
}

json Devices::backupGrantConfirm(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"grant", ops::backup_grants::toJson(
                          ops::backup_grants::confirm(actorOf(session), selfOf(session), requiredGrantId(payload)))}};
}

json Devices::backupGrantRevoke(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"grant", ops::backup_grants::toJson(
                          ops::backup_grants::revoke(actorOf(session), selfOf(session), requiredGrantId(payload)))}};
}

json Devices::remoteStatus(const std::shared_ptr<Session>& session) {
    const auto& actor = actorOf(session);
    const auto status = devices::remoteStatus(actor);
    const auto d = devices::remoteDiagnostics(actor);
    const auto opt = [](const std::optional<std::string>& v) { return v ? json(*v) : json(nullptr); };
    return {{"status", statusJson(status)},
            {"diagnostics",
             {{"bind", d.bind},
              {"ipv6", d.ipv6},
              {"candidates", candidatesJson(d.candidates)},
              {"firewall", {{"detected", d.firewall.detected},
                            {"active", d.firewall.active ? json(*d.firewall.active) : json(nullptr)},
                            {"hint", opt(d.firewall.hint)}}},
              {"last_remote_device_at", d.last_remote_device ? json(static_cast<int64_t>(d.last_remote_device->at))
                                                             : json(nullptr)},
              {"last_remote_device_ip", d.last_remote_device ? json(d.last_remote_device->ip) : json(nullptr)}}}};
}

json Devices::remoteEnable(const std::shared_ptr<Session>& session) {
    return {{"status", statusJson(devices::setRemote(actorOf(session), true))}};
}

json Devices::remoteDisable(const std::shared_ptr<Session>& session) {
    return {{"status", statusJson(devices::setRemote(actorOf(session), false))}};
}

}
