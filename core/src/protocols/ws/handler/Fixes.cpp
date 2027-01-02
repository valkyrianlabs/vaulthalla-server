#include "protocols/ws/handler/Fixes.hpp"

#include "ops/Error.hpp"
#include "ops/Fixes.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/identities/User.hpp"

#include <nlohmann/json.hpp>

#include <limits>

namespace vh::protocols::ws::handler {

namespace {

std::optional<std::uint32_t> fixNumber(const nlohmann::json& payload, const char* key) {
    const auto it = payload.find(key);
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_number_unsigned() || it->get<std::uint64_t>() > std::numeric_limits<std::int32_t>::max())
        throw ops::Invalid(std::string(key) + " has the wrong type");
    return it->get<std::uint32_t>();
}

}

nlohmann::json Fixes::rulesList(const nlohmann::json&, const std::shared_ptr<Session>& session) {
    return ops::fixes::rules(session ? session->user : nullptr);
}

nlohmann::json Fixes::apply(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    if (!payload.is_object()) throw ops::Invalid("diag.fix.apply expects an object");
    const auto rule = payload.find("rule");
    if (rule == payload.end() || !rule->is_string()) throw ops::Invalid("rule is required");
    const auto vault = fixNumber(payload, "vault_id");
    if (!vault || *vault == 0) throw ops::Invalid("vault_id is required");
    return ops::fixes::apply(session ? session->user : nullptr,
                             {.rule = rule->get<std::string>(), .vault_id = *vault, .remote_id = fixNumber(payload, "remote_id")});
}

}
