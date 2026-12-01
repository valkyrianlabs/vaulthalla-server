#include "protocols/ws/handler/lockbox/Public.hpp"

#include "lockbox/Manager.hpp"
#include "lockbox/Types.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"
#include "protocols/ws/handler/lockbox/Lockboxes.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

namespace vh::protocols::ws::handler::lockbox {
namespace lockbox_public_handler_detail {

// The router runs these on a /ws/lockbox session only; refused here for anything else as well (fail closed).
void requireLockboxSocket(const std::shared_ptr<Session>& session) {
    if (!session || session->closing() || !session->isLockboxPublic() || session->user)
        throw ops::Denied("Lockbox links open on the lockbox page only");
}

[[nodiscard]] std::string requiredText(const json& payload, const char* field) {
    if (!payload.is_object()) throw std::invalid_argument("Lockbox payload must be an object");
    const auto it = payload.find(field);
    if (it == payload.end() || it->is_null()) throw std::invalid_argument(std::string("Missing required field: ") + field);
    if (!it->is_string()) throw std::invalid_argument(std::string(field) + " must be a string");
    return it->get<std::string>();
}

[[nodiscard]] std::optional<std::string> nonEmpty(const std::string& value) {
    if (value.empty()) return std::nullopt;
    return value;
}

}
namespace public_detail = lockbox_public_handler_detail;

json Public::open(const json& payload, const std::shared_ptr<Session>& session) try {
    public_detail::requireLockboxSocket(session);
    const auto token = public_detail::requiredText(payload, "token");
    const auto result = Lockboxes::manager()->publicOpen(token);
    json out{{"lockbox_id", result.lockbox_id},
             {"state", vh::lockbox::to_string(result.state)},
             {"expires_at", static_cast<int64_t>(result.expires_at)}};
    if (result.template_json) out["template"] = *result.template_json;
    return out;
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Public::submit(const json& payload, const std::shared_ptr<Session>& session) try {
    public_detail::requireLockboxSocket(session);
    const auto result = Lockboxes::manager()->publicSubmit({
        .token = public_detail::requiredText(payload, "token"),
        .envelope_base64 = public_detail::requiredText(payload, "envelope"),
        // The forwarded client the rate limiter keys on, never the proxy's 127.0.0.1.
        .client_address = public_detail::nonEmpty(session->recordedClientAddress()),
        .user_agent = public_detail::nonEmpty(session->userAgent),
    });
    return {{"sealed_at", static_cast<int64_t>(result.sealed_at)}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

}
