#include "protocols/ws/handler/lockbox/Lockboxes.hpp"

#include "device/Peer.hpp"
#include "rbac/identities/User.hpp"
#include "lockbox/Manager.hpp"
#include "lockbox/Types.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace vh::protocols::ws::handler::lockbox {
namespace lockboxes_handler_detail {

[[nodiscard]] std::shared_ptr<vh::lockbox::Manager> defaultManager() {
    return std::make_shared<vh::lockbox::Manager>();
}

[[nodiscard]] Lockboxes::ManagerFactory& managerFactory() {
    static Lockboxes::ManagerFactory factory = defaultManager;
    return factory;
}

[[nodiscard]] const json& objectPayload(const json& payload) {
    if (!payload.is_object()) throw std::invalid_argument("Lockbox payload must be an object");
    return payload;
}

[[nodiscard]] std::string requiredString(const json& payload, const char* field) {
    const auto it = payload.find(field);
    if (it == payload.end() || it->is_null()) throw std::invalid_argument(std::string("Missing required field: ") + field);
    if (!it->is_string()) throw std::invalid_argument(std::string(field) + " must be a string");
    return it->get<std::string>();
}

[[nodiscard]] std::optional<std::string> optionalString(const json& payload, const char* field) {
    const auto it = payload.find(field);
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_string()) throw std::invalid_argument(std::string(field) + " must be a string");
    return it->get<std::string>();
}

[[nodiscard]] json nullableTime(const std::optional<std::time_t>& t) { return t ? json(static_cast<int64_t>(*t)) : json(nullptr); }

[[nodiscard]] json nullableText(const std::optional<std::string>& s) { return s ? json(*s) : json(nullptr); }

[[nodiscard]] vh::lockbox::CreateRequest createRequest(const json& body) {
    vh::lockbox::CreateRequest request;
    request.template_json = requiredString(body, "template");

    const auto opener = body.find("opener");
    if (opener == body.end() || !opener->is_object()) throw std::invalid_argument("opener must be an object");
    const auto kind = requiredString(*opener, "kind");
    if (kind == "device") request.opener.kind = vh::lockbox::OpenerKind::Device;
    else if (kind == "console") request.opener.kind = vh::lockbox::OpenerKind::Console;
    else throw std::invalid_argument("opener.kind must be device or console");
    request.opener.key_sha256 = requiredString(*opener, "key_sha256");
    request.opener.wrap = optionalString(*opener, "wrap");

    if (const auto expires = body.find("expires_in_seconds"); expires != body.end() && !expires->is_null()) {
        if (!expires->is_number_integer()) throw std::invalid_argument("expires_in_seconds must be an integer");
        request.expires_in_seconds = expires->get<int64_t>();
    }
    return request;
}

}
namespace detail = lockboxes_handler_detail;

vh::lockbox::Caller Lockboxes::callerOf(const std::shared_ptr<Session>& session) {
    if (!session || session->closing() || !session->user)
        throw ops::Denied("Lockboxes are managed from a signed-in console or a paired device");
    if (session->isDeviceSession()) {
        // A device acts as its user, bound to its own devices row (it is the opener of what it creates). A scoped or
        // relayed device never gets here past the router; refused here as well.
        const auto& peer = session->devicePeer();
        if (!peer || !peer->paired() || peer->scoped() || peer->readOnly())
            throw ops::Denied("This device can't manage lockboxes");
        return {.user_id = session->user->id, .device_id = peer->deviceRowId};
    }
    if (session->mode() != SessionMode::Human)
        throw ops::Denied("Lockboxes are managed from a signed-in console or a paired device");
    return {.user_id = session->user->id};
}

json Lockboxes::lockboxJson(const vh::lockbox::Lockbox& l) {
    json out{{"id", l.id},
             {"owner_id", l.owner_id},
             {"title", l.title},
             {"template_sha256", vh::lockbox::toHex(l.template_sha256)},
             {"state", vh::lockbox::to_string(l.state)},
             {"opener_kind", vh::lockbox::to_string(l.opener_kind)},
             {"opener_device_id", l.opener_device_id ? json(*l.opener_device_id) : json(nullptr)},
             {"opener_key_sha256", vh::lockbox::toHex(l.opener_key_sha256)},
             {"created_at", static_cast<int64_t>(l.created_at)},
             {"expires_at", static_cast<int64_t>(l.expires_at)},
             {"sealed_at", detail::nullableTime(l.sealed_at)},
             {"sealed_until", detail::nullableTime(l.sealed_until)},
             {"closed_at", detail::nullableTime(l.closed_at)},
             {"submitter_address", detail::nullableText(l.submitter_address)},
             {"submitter_user_agent", detail::nullableText(l.submitter_user_agent)}};
    if (!l.template_json.empty()) out["template"] = l.template_json;
    if (l.opener_wrap) out["opener_wrap"] = *l.opener_wrap;
    return out;
}

json Lockboxes::create(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto request = detail::createRequest(detail::objectPayload(payload));
    const auto result = manager()->create(caller, request);
    return {{"lockbox", lockboxJson(result.lockbox)},
            {"public_token", result.public_token},
            {"public_url_path", result.public_url_path}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::list(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto scope = detail::optionalString(detail::objectPayload(payload), "scope").value_or("own");
    if (scope != "own" && scope != "all") throw std::invalid_argument("scope must be own or all");
    const auto rows = manager()->list(caller, scope == "all" ? vh::lockbox::ListScope::All : vh::lockbox::ListScope::Own);
    json out = json::array();
    for (const auto& row : rows) out.push_back(lockboxJson(row));
    return {{"lockboxes", std::move(out)}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::get(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto id = detail::requiredString(detail::objectPayload(payload), "id");
    return {{"lockbox", lockboxJson(manager()->get(caller, id))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::collect(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto id = detail::requiredString(detail::objectPayload(payload), "id");
    const auto result = manager()->collect(caller, id);
    return {{"lockbox", lockboxJson(result.lockbox)}, {"envelope", result.envelope_base64}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::purge(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto id = detail::requiredString(detail::objectPayload(payload), "id");
    return {{"lockbox", lockboxJson(manager()->purge(caller, id))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::revoke(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto id = detail::requiredString(detail::objectPayload(payload), "id");
    return {{"lockbox", lockboxJson(manager()->revoke(caller, id))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Lockboxes::remove(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto caller = callerOf(session);
    const auto id = detail::requiredString(detail::objectPayload(payload), "id");
    manager()->remove(caller, id);
    return {{"id", id}, {"deleted", true}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

std::shared_ptr<vh::lockbox::Manager> Lockboxes::manager() {
    auto instance = detail::managerFactory()();
    if (!instance) throw std::runtime_error("Lockbox manager is unavailable");
    return instance;
}

void Lockboxes::setManagerFactoryForTesting(ManagerFactory factory) {
    if (!factory) throw std::invalid_argument("Lockbox manager factory is required");
    detail::managerFactory() = std::move(factory);
}

void Lockboxes::resetManagerFactoryForTesting() {
    detail::managerFactory() = detail::defaultManager;
}

}
