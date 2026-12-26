#include "protocols/ws/handler/Trash.hpp"

#include "ops/Error.hpp"
#include "ops/Trash.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace vh::protocols::ws::handler {

namespace trash_payload {

uint32_t vault(const json& payload) { return payload.at("vault_id").get<uint32_t>(); }

template <class T>
std::optional<T> field(const json& payload, const char* name) {
    if (!payload.contains(name) || payload.at(name).is_null()) return std::nullopt;
    return payload.at(name).get<T>();
}

}

json Trash::list(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = trash_payload;
    return {{"trash", vh::ops::trash::toJson(vh::ops::trash::list(
                          session->user, d::vault(payload),
                          {.under = d::field<std::string>(payload, "path"), .before = d::field<uint32_t>(payload, "before"),
                           .limit = d::field<std::size_t>(payload, "limit").value_or(vh::ops::trash::kPage)}))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Trash::restore(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = trash_payload;
    return {{"result", vh::ops::trash::toJson(vh::ops::trash::restore(session->user, d::vault(payload),
                                                                      payload.at("ids").get<std::vector<uint32_t>>(),
                                                                      d::field<bool>(payload, "in_place").value_or(false)))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Trash::empty(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = trash_payload;
    return {{"result", vh::ops::trash::toJson(vh::ops::trash::empty(
                           session->user, d::vault(payload),
                           {.ids = d::field<std::vector<uint32_t>>(payload, "ids").value_or(std::vector<uint32_t>{}),
                            .all = d::field<bool>(payload, "all").value_or(false),
                            .confirm = d::field<bool>(payload, "confirm").value_or(false)}))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Trash::keepGet(const json& payload, const std::shared_ptr<Session>& session) try {
    return {{"keep", vh::ops::trash::toJson(vh::ops::trash::keep(session->user, trash_payload::vault(payload)))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Trash::keepSet(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = trash_payload;
    if (!payload.contains("seconds")) throw vh::ops::Invalid("seconds is required (null: as the server's setting)");
    return {{"keep", vh::ops::trash::toJson(vh::ops::trash::setKeep(session->user, d::vault(payload),
                                                                    d::field<int64_t>(payload, "seconds"),
                                                                    d::field<bool>(payload, "confirm").value_or(false)))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

}
