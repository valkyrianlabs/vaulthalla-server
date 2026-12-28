#include "ops/BucketRule.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Vault.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Sync.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>

namespace vh::ops::bucket_rule {

namespace {

using VaultPerm = rbac::permission::admin::VaultPermissions;
using SyncConfigPerm = rbac::permission::vault::sync::SyncConfigPermissions;
using Rule = db::query::sync::BucketRule;

std::shared_ptr<storage::CloudEngine> bucketEngine(const Actor& actor, const uint32_t vaultId, const bool change) {
    requireActor(actor);
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    const auto may = [&](const VaultPerm perm) {
        return vault && rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = perm, .vault = vault});
    };
    if (change && may(VaultPerm::View)) vh::mirror::access::refuseIfHeld(vaultId, "vault.sync.bucket");
    if (!may(change ? VaultPerm::Edit : VaultPerm::View))
        throw Denied(change ? "you do not have permission to edit this vault" : "you do not have permission to view this vault");
    if (!rbac::resolver::Vault::has<SyncConfigPerm>(
            {.user = actor, .permission = change ? SyncConfigPerm::Edit : SyncConfigPerm::View, .vault_id = vaultId}))
        throw Denied(change ? "you do not have permission to change this vault's sync settings"
                            : "you do not have permission to view this vault's sync settings");
    const auto& manager = runtime::Deps::get().storageManager;
    auto engine = manager ? std::dynamic_pointer_cast<storage::CloudEngine>(manager->getEngine(vaultId)) : nullptr;
    if (!engine || engine->remotes().empty()) throw Invalid("vault " + vault->name + " has no bucket");
    return engine;
}

// Of several buckets the first that is stopped, else the first.
const storage::Remote& toldAbout(const storage::CloudEngine& engine) {
    for (const auto& r : engine.remotes())
        if (Rule::bucket(r->ref()).stopped_at) return *r;
    return *engine.remotes().front();
}

Status statusOf(const storage::CloudEngine& engine, const uint64_t offset, const Names& names) {
    const auto& remote = toldAbout(engine);
    const auto policy = engine.remote_policy();
    Status s{.vault_id = engine.vault->id, .vault_name = engine.vault->name, .bucket = remote.row().bucket,
             .readable = !engine.opaqueLayout(), .state = Rule::bucket(remote.ref()),
             .not_taken = Rule::notTaken(remote.ref(), kNamed, offset),
             .changes = db::query::sync::Event::bucketChanges(remote.ref())};
    if (s.readable) {
        s.conflict_policy = to_string(policy->conflict_policy);
        const auto objects = db::query::sync::RemoteObjectIndex::count(remote.ref());
        s.list_every_seconds = policy->list_every ? policy->list_every->count()
                                                  : sync::Cloud::listedEvery(objects).count();
    }
    s.conflicts = db::query::sync::Conflict::openForVault(engine.vault->id).size();
    if (s.state.stopped_at) {
        s.to_send = Rule::filesOf(engine.vault->id);
        for (const auto& f : db::query::fs::LocalSpace::lost(engine.vault->id)) {
            ++s.lost.files;
            s.lost.bytes += f.size_bytes;
            if (s.lost_first.size() < kNamed) s.lost_first.emplace_back(f.path.string(), f.size_bytes);
        }
        s.to_send.files -= std::min(s.to_send.files, s.lost.files);
        s.to_send.bytes -= std::min(s.to_send.bytes, s.lost.bytes);
    }
    if (names && !names(*engine.vault)) {
        s.names_hidden = !s.not_taken.first.empty() || !s.lost_first.empty();
        s.not_taken.first.clear();
        s.lost_first.clear();
    }
    return s;
}

}

Status get(const Actor& actor, const uint32_t vaultId, const uint64_t offset, const Names& names) {
    return statusOf(*bucketEngine(actor, vaultId, false), offset, names);
}

Status resend(const Actor& actor, const uint32_t vaultId, const std::optional<std::string>& bucket, const Names& names) {
    const auto engine = bucketEngine(actor, vaultId, true);
    const auto& remote = toldAbout(*engine);
    if ((bucket && *bucket != remote.row().bucket) || !Rule::startOver(remote.ref()))
        throw Refused("bucket_not_stopped", "vault " + engine->vault->name + " syncs with its bucket: there is nothing to send again");
    vh::audit::record({.action = "vault.sync.bucket.resend", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                   .actor = actor->name(), .vault_id = vaultId, .details = {{"bucket", remote.row().bucket}}},
                  fmt::format("[ops::bucket_rule] {} let vault {} upload everything to its bucket again", actor->name(), vaultId));
    if (const auto& controller = runtime::Deps::get().syncController) controller->runNow(vaultId);
    return statusOf(*engine, 0, names);
}

nlohmann::json toJson(const Status& s) {
    const auto time = [](const std::optional<std::time_t>& t) { return t ? nlohmann::json(*t) : nlohmann::json(nullptr); };
    auto first = nlohmann::json::array();
    for (const auto& n : s.not_taken.first)
        first.push_back({{"path", n.key}, {"reason", n.why}, {"bytes", n.bytes}, {"since", n.since}});
    nlohmann::json out{{"vault_id", s.vault_id}, {"vault_name", s.vault_name}, {"bucket", s.bucket}, {"readable", s.readable},
                       {"conflict_policy", s.readable ? nlohmann::json(s.conflict_policy) : nlohmann::json(nullptr)},
                       {"list_every_seconds", s.list_every_seconds ? nlohmann::json(*s.list_every_seconds) : nlohmann::json(nullptr)},
                       {"listed_at", time(s.state.listed_at)}, {"stopped_at", time(s.state.stopped_at)}, {"never_sent", nullptr},
                       {"server_joined_at", time(s.state.joined_at)},
                       {"not_taken", {{"files", s.not_taken.total}, {"bytes", s.not_taken.bytes}, {"first", std::move(first)}}},
                       {"changes", {{"days", s.changes.days}, {"put_back", s.changes.put_back}, {"followed", s.changes.followed},
                                    {"last_at", time(s.changes.last_at)}, {"held", s.changes.held}}},
                       {"conflicts", s.conflicts}, {"names_hidden", s.names_hidden}, {"to_send", nullptr}, {"lost", nullptr}};
    if (s.state.stopped_at) {
        out["to_send"] = {{"files", s.to_send.files}, {"bytes", s.to_send.bytes}};
        auto lost = nlohmann::json::array();
        for (const auto& [path, bytes] : s.lost_first) lost.push_back({{"path", path}, {"bytes", bytes}});
        out["lost"] = {{"files", s.lost.files}, {"bytes", s.lost.bytes}, {"first", std::move(lost)}};
    }
    if (const auto& u = s.state.unsent) out["never_sent"] = {{"files", u->files}, {"bytes", u->bytes}, {"at", u->at}};
    return out;
}

}
