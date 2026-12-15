#include "protocols/ws/handler/StepUp.hpp"

#include "auth/identity/Gate.hpp"
#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Error.hpp"
#include "ops/VaultIdentity.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/core/Refusal.hpp"

#include <chrono>

namespace vh::protocols::ws::handler {

namespace {

auth::stepup::Family stepUpHandlerFamily(const json& payload) {
    if (!payload.contains("family") || !payload.at("family").is_string()) throw ops::Invalid("family is required");
    const auto family = auth::stepup::parseFamily(payload.at("family").get<std::string>());
    if (!family) throw ops::Invalid("unknown step-up family");
    return *family;
}

// The optional vault_id an identity prompt names (audited with its cancel, failure and grant).
std::optional<uint32_t> stepUpHandlerVaultId(const json& payload) {
    if (!payload.contains("vault_id") || payload.at("vault_id").is_null()) return std::nullopt;
    if (!payload.at("vault_id").is_number_unsigned() || payload.at("vault_id").get<uint64_t>() == 0 ||
        payload.at("vault_id").get<uint64_t>() > UINT32_MAX)
        throw ops::Invalid("vault_id is a positive integer");
    return payload.at("vault_id").get<uint32_t>();
}

unsigned int identityHandlerVaultId(const json& payload) {
    const auto id = payload.is_object() ? stepUpHandlerVaultId(payload) : std::nullopt;
    if (!id) throw ops::Invalid("vault_id is required (a positive integer)");
    return *id;
}

std::optional<bool> identityHandlerFlag(const json& payload, const char* key) {
    if (!payload.contains(key) || payload.at(key).is_null()) return std::nullopt;
    if (!payload.at(key).is_boolean()) throw ops::Invalid(std::string(key) + " must be true or false");
    return payload.at(key).get<bool>();
}

const ops::Actor& identityHandlerActor(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return session->user;
}

}

json StepUp::begin(const json& payload, const std::shared_ptr<Session>& session) {
    const auto family = stepUpHandlerFamily(payload);
    std::optional<std::string> target;
    if (payload.contains("target") && !payload.at("target").is_null()) {
        if (!payload.at("target").is_string()) throw ops::Invalid("target is a string");
        target = payload.at("target").get<std::string>();
    }
    return auth::stepup::begin(session, family, target, stepUpHandlerVaultId(payload));
}

json StepUp::cancel(const json& payload, const std::shared_ptr<Session>& session) {
    auth::stepup::cancel(session, stepUpHandlerFamily(payload), stepUpHandlerVaultId(payload));
    return {{"cancelled", true}};
}

json Identity::status(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    const auto st = auth::identity::status(session);
    const auto& cfg = config::Registry::get().auth.identity_check;
    return {{"verified", st.verified},
            {"expires_in", st.expires_in ? json(st.expires_in->count()) : json(nullptr)},
            {"idle_seconds", auth::identity::idle().count()},
            {"all_vaults", cfg.all_vaults},
            {"paused_for", st.paused_for ? json(st.paused_for->count()) : json(nullptr)},
            {"can_verify", auth::identity::signInKey(session).has_value()},
            {"methods", auth::identity::methods(session)}};
}

json Identity::lock(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return {{"locked", true}, {"was_verified", auth::identity::lock(session)}};
}

json Identity::vaultStatus(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_identity::toJson(
        ops::vault_identity::status(identityHandlerActor(session), identityHandlerVaultId(payload)));
}

json Identity::vaultSet(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_identity::toJson(ops::vault_identity::set(
        identityHandlerActor(session), {.vault_id = identityHandlerVaultId(payload),
                                        .required = identityHandlerFlag(payload, "required"),
                                        .allow_s3 = identityHandlerFlag(payload, "allow_s3"),
                                        .allow_shares = identityHandlerFlag(payload, "allow_shares")}));
}

json StepUp::finish(const json& payload, const std::shared_ptr<Session>& session) {
    const auto done = auth::stepup::finish(session, payload);
    if (!done.grant) {
        throw core::DetailedRefusal(
            "step_up_failed",
            done.attempts_remaining == 0 ? "Too many failed attempts: this session was signed out. Sign in again."
                                         : "That didn't work. Try again.",
            {{"attempts_remaining", done.attempts_remaining}});
    }
    const auto& g = *done.grant;
    // An identity check: no grant is kept, the sign-in is identity verified (it slides with use).
    return {{"family", std::string(auth::stepup::to_string(g.family))},
            {"target", g.target ? json(*g.target) : json(nullptr)},
            {"expires_at", std::chrono::duration_cast<std::chrono::seconds>(g.expires_at.time_since_epoch()).count()},
            {"uses", auth::stepup::targetBound(g.family) ? json(1) : json(nullptr)}};
}

}
