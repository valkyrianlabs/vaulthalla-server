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

std::optional<std::string> textOf(const json& payload, const char* name) {
    return payload.contains(name) && !payload.at(name).is_null() ? std::make_optional(payload.at(name).get<std::string>())
                                                                 : std::nullopt;
}

json orNull(const std::optional<local::Job>& job) { return job ? local::toJson(*job) : json(nullptr); }

template <class Report>
json begun(const local::Begun<Report>& b) { return {{"report", local::toJson(b.report)}, {"job", orNull(b.job)}}; }

}

json Local::keepSet(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    return d::begun(d::local::beginSet(session->user, vault, path, d::flag(payload, "keep", true),
                                       d::flag(payload, "apply", false)));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::storeSet(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    const auto [vault, path] = d::at(payload);
    const auto where = payload.at("where").get<std::string>();
    if (where != "disk" && where != "cloud") throw vh::ops::Invalid("where must be disk or cloud");
    const bool apply = d::flag(payload, "apply", false);
    if (where == "cloud")
        return {{"cloud", d::local::toJson(d::local::storeInCloud(session->user, vault, path,
                                                                  {.send = apply,
                                                                   .archived_ok = d::flag(payload, "archived_ok", false)}))},
                {"disk", nullptr}, {"job", nullptr}};
    const auto begun = d::local::beginStoreOnDisk(session->user, vault, path, apply);
    return {{"cloud", nullptr}, {"disk", d::local::toJson(begun.report)}, {"job", d::orNull(begun.job)}};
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
    return d::begun(d::local::beginFree(session->user, vault, path,
                                        {.send = d::flag(payload, "apply", false),
                                         .archived_ok = d::flag(payload, "archived_ok", false),
                                         .confirm = d::textOf(payload, "confirm")}));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::status(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    return {{"status", d::local::toJson(d::local::status(session->user, payload.at("vault_id").get<uint32_t>()))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::job(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    return {{"job", d::orNull(d::local::job(session->user, payload.at("vault_id").get<uint32_t>()))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Local::jobStop(const json& payload, const std::shared_ptr<Session>& session) try {
    namespace d = fs_local_payload;
    return {{"job", d::local::toJson(d::local::stopJob(session->user, payload.at("vault_id").get<uint32_t>(),
                                                       payload.at("id").get<uint64_t>()))}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

}
