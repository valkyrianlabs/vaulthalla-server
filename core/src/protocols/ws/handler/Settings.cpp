#include "protocols/ws/handler/Settings.hpp"
#include "ops/Error.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/ws/Session.hpp"
#include "config/Registry.hpp"
#include "config/Config.hpp"
#include "ops/Config.hpp"

#include <nlohmann/json.hpp>

namespace vh::protocols::ws::handler {

namespace {

// A size is there twice, exact as <key>_bytes and as <key>_mb or a text for older clients (config::sizeOf). One that only
// sent the latter means it: the exact one the server filled in goes.
void sizeAsSent(json& merged, const json& sent) {
    if (!merged.is_object() || !sent.is_object()) return;
    for (const auto& [key, value] : sent.items()) {
        if (value.is_object()) {
            if (const auto it = merged.find(key); it != merged.end()) sizeAsSent(*it, value);
            continue;
        }
        const auto exact = (key.ends_with("_mb") ? key.substr(0, key.size() - 3) : key) + "_bytes";
        if (!sent.contains(exact)) merged.erase(exact);
    }
}

}

json Settings::get(const std::shared_ptr<Session>& session) {
    // TODO: need to make settings granular by permissions
    if (!session->user->isSuperAdmin()) throw vh::ops::Denied("Permission denied: Only admins can view settings");
    return {{"settings", vh::config::Registry::get()}};
}

json Settings::policy(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw std::runtime_error("User not authenticated");
    const auto& cfg = vh::config::Registry::get();
    return {{"policy", {{"sharing", cfg.sharing}, {"vaults", cfg.vaults}}}};
}

json Settings::update(const json& payload, const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw std::runtime_error("User not authenticated");
    if (!payload.is_object()) throw vh::ops::Invalid("settings.update expects an object of settings sections");

    // Partial update: merge the payload onto the current settings so sections/fields the client didn't send
    // (or doesn't model) keep their values instead of being reset or rejected. Secrets are not part of this
    // JSON (the DB password is TPM-sealed, the JWT secret lives in the secrets manager) and can't be set here.
    // ops::config validates (email included) and applies it (an s3_gateway.enabled change restarts the gateway).
    nlohmann::json merged = vh::config::Registry::get();
    merged.merge_patch(payload);
    sizeAsSent(merged, payload);
    return {{"settings", ops::config::saveSettings(session->user, merged)}};
}

}
