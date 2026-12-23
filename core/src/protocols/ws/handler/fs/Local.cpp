#include "protocols/ws/handler/fs/Local.hpp"

#include "ops/Error.hpp"
#include "ops/FsLocal.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"
#include "share/Scope.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <optional>
#include <string>
#include <utility>

namespace vh::protocols::ws::handler::fs {

namespace fs_local_payload {

namespace local = vh::ops::fs::local;

std::pair<uint32_t, std::filesystem::path> at(const json& payload) {
    const auto path = payload.at("path").get<std::string>();
    if (!vh::share::Scope::contains("/", path)) throw vh::ops::Invalid("the path escapes the vault");
    return {payload.at("vault_id").get<uint32_t>(), vh::share::Scope::normalizeVaultPath(path)};
}

bool flag(const json& payload, const char* name, const bool fallback) {
    return payload.contains(name) && !payload.at(name).is_null() ? payload.at(name).get<bool>() : fallback;
}

}

json Local::keepSet(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    return d::local::toJson(d::local::set(session->user, vault, path, d::flag(payload, "keep", true),
                                          d::flag(payload, "fetch", false), d::local::kWsRunSeconds));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::keepClear(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    return {{"view", d::local::toJson(d::local::clear(session->user, vault, path))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::keepShow(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    return {{"view", d::local::toJson(d::local::show(session->user, vault, path))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::free(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    d::local::FreeAsk ask{.send = d::flag(payload, "apply", false), .archived_ok = d::flag(payload, "archived_ok", false),
                          .confirm = std::nullopt, .seconds = d::local::kWsRunSeconds};
    if (payload.contains("confirm") && !payload.at("confirm").is_null()) ask.confirm = payload.at("confirm").get<std::string>();
    return d::local::toJson(d::local::free(session->user, vault, path, ask));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

}
