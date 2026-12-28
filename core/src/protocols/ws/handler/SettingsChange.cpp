#include "protocols/ws/handler/SettingsChange.hpp"

#include "ops/SettingsChange.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <limits>
#include <optional>
#include <string>

namespace vh::protocols::ws::handler {

namespace change = vh::ops::settings_change;

namespace {

std::optional<std::string> changeText(const json& payload, const char* key) {
    const auto it = payload.find(key);
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_string()) throw vh::ops::Invalid(std::string(key) + " must be a string");
    return it->get<std::string>();
}

std::string changeRequired(const json& payload, const char* key) {
    auto value = changeText(payload, key);
    if (!value) throw vh::ops::Invalid(std::string(key) + " is required");
    return *value;
}

bool changeConfirmed(const json& payload) {
    const auto it = payload.find("confirm");
    if (it == payload.end() || it->is_null()) return false;
    if (!it->is_boolean()) throw vh::ops::Invalid("confirm must be true or false");
    return it->get<bool>();
}

change::Ask changeOf(const json& payload) {
    change::Ask out{.part = changeRequired(payload, "part"), .origin = changeText(payload, "origin")};
    if (const auto it = payload.find("vault_id"); it != payload.end() && !it->is_null()) {
        if (!it->is_number_unsigned() || it->get<uint64_t>() > std::numeric_limits<uint32_t>::max())
            throw vh::ops::Invalid("vault_id must be a vault's id");
        out.vault_id = it->get<uint32_t>();
    }
    return out;
}

change::Change changeTo(const json& payload) {
    return {.of = changeOf(payload), .choice = changeRequired(payload, "choice"), .value = changeText(payload, "value"),
            .confirm = changeConfirmed(payload)};
}

}

json SettingsChange::get(const json& payload, const std::shared_ptr<Session>& session) {
    return change::get(session->user, changeText(payload, "origin"));
}

json SettingsChange::question(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"question", change::question(session->user, changeOf(payload))}};
}

json SettingsChange::review(const json& payload, const std::shared_ptr<Session>& session) {
    return change::review(session->user, changeTo(payload));
}

json SettingsChange::save(const json& payload, const std::shared_ptr<Session>& session) {
    return change::save(session->user, changeTo(payload));
}

json SettingsChange::undo(const json& payload, const std::shared_ptr<Session>& session) {
    return change::undo(session->user, changeRequired(payload, "undo"), changeConfirmed(payload));
}

}
