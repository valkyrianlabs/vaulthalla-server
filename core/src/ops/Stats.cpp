#include "ops/Stats.hpp"

#include "db/query/vault/Vault.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Stats.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/resolver/admin/all.hpp"

#include <nlohmann/json.hpp>

#include <exception>
#include <string>

namespace vh::ops::stats {

namespace {

bool ownsVault(const Actor& actor, const std::uint32_t vaultId) {
    try {
        return db::query::vault::Vault::getVaultOwnerId(vaultId) == actor->id;
    } catch (const std::exception&) {
        return false;
    }
}

}

bool canViewSystem(const Actor& actor) {
    if (!actor) return false;
    using Perm = rbac::permission::admin::StatsPermissions;
    return rbac::resolver::Admin::has<Perm>({.user = actor, .permission = Perm::View});
}

void requireSystem(const Actor& actor, const std::string_view what) {
    requireActor(actor);
    if (!canViewSystem(actor)) throw Denied("viewing " + std::string(what) + " needs the admin.stats.view permission");
}

bool canViewVault(const Actor& actor, const std::uint32_t vaultId) {
    if (!actor) return false;
    if (ownsVault(actor, vaultId)) return true;
    using Perm = rbac::permission::admin::VaultPermissions;
    return rbac::resolver::Admin::has<Perm>({.user = actor, .permissions = {Perm::View, Perm::ViewStats}, .vault_id = vaultId});
}

void requireVault(const Actor& actor, const std::uint32_t vaultId, const std::string_view what) {
    requireActor(actor);
    if (!canViewVault(actor, vaultId))
        throw Denied("you do not have permission to view " + std::string(what) + " for this vault");
}

nlohmann::json syncRunJson(const db::query::sync::Event::Run& run) {
    const auto orNull = [](const auto& value) { return value ? nlohmann::json(*value) : nlohmann::json(nullptr); };
    return {{"id", run.id},
            {"run_uuid", run.run_uuid},
            {"remote_id", orNull(run.remote_id)},
            {"status", run.status},
            {"trigger", run.trigger},
            {"retry_attempt", run.retry_attempt},
            {"started_at", run.started_at},
            {"ended_at", orNull(run.ended_at)},
            {"heartbeat_at", orNull(run.heartbeat_at)},
            {"duration_seconds", run.ended_at ? nlohmann::json(*run.ended_at > run.started_at ? *run.ended_at - run.started_at : 0)
                                              : nlohmann::json(nullptr)},
            {"num_ops_total", run.num_ops_total},
            {"num_failed_ops", run.num_failed_ops},
            {"num_conflicts", run.num_conflicts},
            {"bytes_up", run.bytes_up},
            {"bytes_down", run.bytes_down},
            {"error_code", orNull(run.error_code)},
            {"error_message", orNull(run.error_message)},
            {"stall_reason", orNull(run.stall_reason)}};
}

nlohmann::json syncRuns(const Actor& actor, const std::uint32_t vaultId, const SyncRunsRequest& request) {
    requireVault(actor, vaultId, "sync runs");
    const auto limit = request.limit.value_or(kDefaultSyncRuns);
    if (limit < 1 || limit > kMaxSyncRuns) throw Invalid("limit must be 1.." + std::to_string(kMaxSyncRuns));
    constexpr std::uint64_t kYear10000 = 253402300800ull;
    if (request.since.value_or(0) > kYear10000 || request.until.value_or(0) > kYear10000)
        throw Invalid("since and until are epoch seconds");
    if (request.since && request.until && *request.since >= *request.until) throw Invalid("since must be before until");
    if (request.beforeId.value_or(1) < 1 || request.beforeId.value_or(1) > 9'007'199'254'740'991ull)
        throw Invalid("before_id is the next_before of the page before");

    // One more than asked for tells whether there are older ones.
    auto found = db::query::sync::Event::runs(vaultId, {.since = request.since, .until = request.until, .before_id = request.beforeId,
                                                        .limit = static_cast<std::size_t>(limit) + 1});
    const bool more = found.size() > limit;
    if (more) found.resize(limit);
    auto runs = nlohmann::json::array();
    for (const auto& run : found) runs.push_back(syncRunJson(run));
    return {{"vault_id", vaultId}, {"runs", std::move(runs)}, {"limit", limit},
            {"next_before", more ? nlohmann::json(found.back().id) : nlohmann::json(nullptr)}};
}

}
