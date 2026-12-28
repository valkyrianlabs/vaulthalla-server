#include "protocols/ws/handler/SyncProgress.hpp"

#include "ops/Error.hpp"
#include "ops/Hybrid.hpp"
#include "ops/BucketRule.hpp"
#include "ops/SyncStatus.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/SyncNotifier.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <limits>
#include <optional>
#include <string>

namespace vh::protocols::ws::handler {

namespace {

// Unity build: every handler shares this anonymous namespace, so the helpers carry the area's name.
std::optional<uint64_t> syncProgressNumber(const json& payload, const char* key) {
    if (!payload.is_object() || !payload.contains(key) || payload.at(key).is_null()) return std::nullopt;
    if (!payload.at(key).is_number_unsigned()) throw ops::Invalid(std::string(key) + " must be a number of 0 or more");
    return payload.at(key).get<uint64_t>();
}

std::optional<uint32_t> syncProgressId(const json& payload, const char* key) {
    const auto id = syncProgressNumber(payload, key);
    if (id && (*id == 0 || *id > std::numeric_limits<uint32_t>::max())) throw ops::Invalid(std::string(key) + " is no id");
    return id;
}

uint32_t syncProgressVault(const json& payload) {
    const auto id = syncProgressId(payload, "vault_id");
    if (!id) throw ops::Invalid("vault_id is required");
    return *id;
}

ops::Actor syncProgressActor(const std::shared_ptr<Session>& session) { return session ? session->user : nullptr; }

}

json SyncProgress::get(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::sync_status::progress(syncProgressActor(session), syncProgressId(payload, "vault_id"),
                                      SyncNotifier::namesFor(session));
}

json SyncProgress::subscribe(const json& payload, const std::shared_ptr<Session>& session) {
    return SyncNotifier::instance()->subscribe(session, syncProgressId(payload, "vault_id"));
}

json SyncProgress::unsubscribe(const json& payload, const std::shared_ptr<Session>& session) {
    SyncNotifier::instance()->unsubscribe(session, syncProgressId(payload, "vault_id"));
    return {{"subscribed", false}};
}

json SyncProgress::hybridReview(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::hybrid::toJson(ops::hybrid::review(syncProgressActor(session), syncProgressVault(payload)));
}

json SyncProgress::hybridConvert(const json& payload, const std::shared_ptr<Session>& session) {
    if (!payload.contains("plan") || !payload.at("plan").is_string()) throw ops::Invalid("plan is required");
    ops::hybrid::Ask ask{.plan = payload.at("plan").get<std::string>(), .cloud = {}, .archived_ok = false};
    if (const auto it = payload.find("archived_ok"); it != payload.end() && !it->is_null()) {
        if (!it->is_boolean()) throw ops::Invalid("archived_ok must be true or false");
        ask.archived_ok = it->get<bool>();
    }
    if (const auto it = payload.find("entries"); it != payload.end() && !it->is_null()) {
        if (!it->is_array()) throw ops::Invalid("entries must be a list");
        for (const auto& entry : *it) {
            const auto where = entry.is_object() ? entry.value("store", std::string{}) : std::string{};
            if ((where != "disk" && where != "cloud") || !entry.contains("path") || !entry.at("path").is_string())
                throw ops::Invalid("each entry has a path and store: disk or cloud");
            ask.cloud[entry.at("path").get<std::string>()] = where == "cloud";
        }
    }
    return ops::hybrid::toJson(ops::hybrid::convert(syncProgressActor(session), syncProgressVault(payload), ask));
}

json SyncProgress::bucketGet(const json& payload, const std::shared_ptr<Session>& session) {
    uint64_t offset = 0;
    if (const auto it = payload.find("offset"); it != payload.end() && !it->is_null()) {
        if (!it->is_number_unsigned()) throw ops::Invalid("offset must be a whole number");
        offset = it->get<uint64_t>();
    }
    return ops::bucket_rule::toJson(ops::bucket_rule::get(syncProgressActor(session), syncProgressVault(payload), offset,
                                                          SyncNotifier::namesFor(session)));
}

json SyncProgress::bucketResend(const json& payload, const std::shared_ptr<Session>& session) {
    std::optional<std::string> bucket;
    if (const auto it = payload.find("bucket"); it != payload.end() && !it->is_null()) {
        if (!it->is_string()) throw ops::Invalid("bucket must be a string");
        bucket = it->get<std::string>();
    }
    return ops::bucket_rule::toJson(ops::bucket_rule::resend(syncProgressActor(session), syncProgressVault(payload), bucket,
                                                             SyncNotifier::namesFor(session)));
}

json SyncProgress::parity(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::sync_status::parity(syncProgressActor(session), syncProgressVault(payload), SyncNotifier::namesFor(session));
}

json SyncProgress::missing(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::sync_status::missing(syncProgressActor(session), syncProgressVault(payload),
                                     {.remote_id = syncProgressId(payload, "remote_id"),
                                      .offset = syncProgressNumber(payload, "offset").value_or(0),
                                      .limit = syncProgressNumber(payload, "limit").value_or(ops::sync_status::kDefaultLimit)},
                                     SyncNotifier::namesFor(session));
}

}
