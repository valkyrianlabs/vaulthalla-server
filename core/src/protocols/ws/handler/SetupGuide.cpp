#include "protocols/ws/handler/SetupGuide.hpp"

#include "ops/SetupGuide.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>

namespace vh::protocols::ws::handler {

namespace guide = vh::ops::setup_guide;

namespace {

std::optional<std::string> guideText(const json& payload, const char* key) {
    const auto it = payload.find(key);
    if (it == payload.end() || it->is_null()) return std::nullopt;
    if (!it->is_string()) throw vh::ops::Invalid(std::string(key) + " must be a string");
    return it->get<std::string>();
}

bool guideConfirmed(const json& payload) {
    const auto it = payload.find("confirm");
    if (it == payload.end() || it->is_null()) return false;
    if (!it->is_boolean()) throw vh::ops::Invalid("confirm must be true or false");
    return it->get<bool>();
}

std::string guideRequired(const json& payload, const char* key) {
    auto value = guideText(payload, key);
    if (!value) throw vh::ops::Invalid(std::string(key) + " is required");
    return *value;
}

}

json SetupGuide::get(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"guide", guide::get(session->user, guideText(payload, "origin"))}};
}

json SetupGuide::state(const std::shared_ptr<Session>& session) { return guide::state(session->user); }

json SetupGuide::answer(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"guide", guide::answer(session->user, {.question = guideRequired(payload, "question"),
                                                    .choice = guideRequired(payload, "choice"),
                                                    .value = guideText(payload, "value"),
                                                    .origin = guideText(payload, "origin"),
                                                    .confirm = guideConfirmed(payload)})}};
}

json SetupGuide::recommended(const json& payload, const std::shared_ptr<Session>& session) {
    return {{"guide", guide::useRecommended(session->user, guideText(payload, "origin"))}};
}

json SetupGuide::update(const json& payload, const std::shared_ptr<Session>& session) {
    return guide::setState(session->user, guideRequired(payload, "status"), guideText(payload, "question"));
}

}
