#include "protocols/ws/handler/OutsideChanges.hpp"

#include "ops/Outside.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

namespace vh::protocols::ws::handler {

namespace outside_payload {

template <class T>
std::optional<T> field(const json& payload, const char* name) {
    if (!payload.is_object() || !payload.contains(name) || payload.at(name).is_null()) return std::nullopt;
    return payload.at(name).get<T>();
}

uint64_t event(const json& payload) { return payload.at("event_id").get<uint64_t>(); }

}

json OutsideChanges::list(const json& payload, const std::shared_ptr<Session>& session) try {
    auto events = json::array();
    const auto vaultId = outside_payload::field<uint32_t>(payload, "vault_id");
    for (const auto& e : vh::ops::outside::list(session->user, vaultId)) events.push_back(vh::ops::outside::toJson(e));
    auto often = json::array();
    for (const auto& o : vh::ops::outside::often(session->user, vaultId)) often.push_back(vh::ops::outside::toJson(o));
    return {{"now", std::time(nullptr)}, {"events", std::move(events)}, {"often", std::move(often)}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json OutsideChanges::files(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = outside_payload;
    return vh::ops::outside::toJson(vh::ops::outside::files(session->user, d::event(payload), d::field<uint64_t>(payload, "offset").value_or(0),
                                                            d::field<std::size_t>(payload, "limit").value_or(vh::ops::outside::kPage)));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json OutsideChanges::decide(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = outside_payload;
    return {{"result", vh::ops::outside::toJson(vh::ops::outside::decide(
                           session->user, d::event(payload),
                           {.ids = d::field<std::vector<uint64_t>>(payload, "ids").value_or(std::vector<uint64_t>{}),
                            .decision = vh::ops::outside::decisionFrom(payload.at("decision").get<std::string>()),
                            .confirm = d::field<bool>(payload, "confirm").value_or(false)}))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json OutsideChanges::hold(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto id = outside_payload::event(payload);
    vh::ops::outside::hold(session->user, id);
    return {{"event_id", id}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

}
