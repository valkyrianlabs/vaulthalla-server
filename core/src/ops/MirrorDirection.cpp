#include "ops/MirrorDirection.hpp"

#include "audit/Trail.hpp"
#include "db/encoding/u8.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/PathVisibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Sync.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "sync/Cloud.hpp"
#include "sync/Controller.hpp"
#include "sync/Planner.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Event.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <utility>

namespace vh::ops::mirror_direction {

namespace {

using sync::model::Action;
using sync::model::ActionType;
using sync::model::RemotePolicy;
using Hold = RemotePolicy::MirrorHold;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using SyncConfigPerm = rbac::permission::vault::sync::SyncConfigPermissions;

std::string pathOf(const Action& action) {
    const auto& file = action.local ? action.local : action.remote;
    return db::encoding::to_utf8_string(vh::fs::model::makeAbsolute(file->path).u8string());
}

// What a pass would do now if the vault were a mirror with this hold. Nothing is written down.
std::pair<std::vector<Action>, uint64_t> planned(const std::shared_ptr<storage::CloudEngine>& engine, const Hold hold) {
    const auto policy = std::make_shared<RemotePolicy>(*engine->remote_policy());
    policy->strategy = RemotePolicy::Strategy::Mirror;
    policy->mirror_hold = hold;
    const auto pass = std::make_shared<sync::Cloud>(engine, *engine->remotes().front());
    pass->event = std::make_shared<sync::model::Event>();
    pass->event->vault_id = engine->vault->id;
    pass->initPreviewBins();
    auto plan = sync::Planner::build(pass, policy);
    return {std::move(plan), pass->oneWay.held};
}

std::shared_ptr<storage::CloudEngine> engineFor(const Actor& actor, const uint32_t vaultId) {
    requireActor(actor);
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    const auto may = [&](const VaultPerm perm) {
        return vault && rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = perm, .vault = vault});
    };
    if (may(VaultPerm::View)) vh::mirror::access::refuseIfHeld(vaultId, "vault.sync.mirror");
    if (!may(VaultPerm::Edit)) throw Denied("you do not have permission to edit this vault");
    if (!rbac::resolver::Vault::has<SyncConfigPerm>({.user = actor, .permission = SyncConfigPerm::Edit, .vault_id = vaultId}))
        throw Denied("you do not have permission to change this vault's sync settings");
    const auto& manager = runtime::Deps::get().storageManager;
    auto engine = manager ? std::dynamic_pointer_cast<storage::CloudEngine>(manager->getEngine(vaultId)) : nullptr;
    if (!engine || engine->remotes().empty()) throw Invalid("vault " + vault->name + " has no bucket: it mirrors nothing");
    return engine;
}

Review look(const Actor& actor, const std::shared_ptr<storage::CloudEngine>& engine, const Names& names) {
    const auto policy = engine->remote_policy();
    Review out{.vault_id = engine->vault->id, .vault_name = engine->vault->name, .hold = {}, .was = {}, .deletes = {},
               .replaces = {}, .sends = {}, .listed_at = db::query::sync::RemoteObjectIndex::listed(
                   engine->remotes().front()->ref()).at, .plan = {}};
    if (policy->strategy != RemotePolicy::Strategy::Mirror)
        throw Invalid("vault " + engine->vault->name + " isn't a mirror (its sync strategy is " + to_string(policy->strategy) +
                      "): there is nothing to confirm");
    out.hold = to_string(policy->mirror_hold);
    if (!out.hold) return out;
    out.was = to_string(policy->conflict_policy);

    // What it does today happens anyway.
    std::set<std::pair<ActionType, std::string>> already;
    for (const auto& action : planned(engine, policy->mirror_hold).first)
        if (action.type != ActionType::Download) already.emplace(action.type, pathOf(action));

    const bool named = !names || names(*engine->vault);
    const PathVisibility visibility(actor, engine);
    std::vector<std::string> lines;
    const auto add = [&](Group& group, const Action& action, const std::string& path) {
        const auto& object = action.remote ? action.remote : action.local;
        ++group.files;
        group.bytes += object->size_bytes;
        lines.push_back(fmt::format("{}|{}|{}|{}", static_cast<int>(action.type), path, object->size_bytes,
                                    action.remote && action.remote->remote_etag ? *action.remote->remote_etag : ""));
        const auto parent = action.local && action.local->parent_id
                                ? std::make_optional(static_cast<uint32_t>(*action.local->parent_id)) : std::nullopt;
        if (!named || !visibility.sees("file", action.local ? action.local->id : 0, parent, path)) out.names_hidden = true;
        else group.first.push_back({path, object->size_bytes});
    };
    for (const auto& action : planned(engine, Hold::None).first) {
        const auto path = pathOf(action);
        if (already.contains({action.type, path})) continue;
        if (action.type == ActionType::DeleteRemote) add(out.deletes, action, path);
        else if (action.type == ActionType::Upload) add(action.remote ? out.replaces : out.sends, action, path);
    }
    for (auto* group : {&out.deletes, &out.replaces, &out.sends}) {
        std::ranges::sort(group->first, {}, &Item::path);
        if (group->first.size() > kNamed) group->first.resize(kNamed);
    }
    std::ranges::sort(lines);
    std::string all = fmt::format("{}|{}\n", out.vault_id, *out.hold);
    for (const auto& line : lines) all += line + "\n";
    out.plan = storage::s3::curl::sha256Hex(all).substr(0, 12);
    return out;
}

nlohmann::json toJson(const Group& group) {
    auto first = nlohmann::json::array();
    for (const auto& item : group.first) first.push_back({{"path", item.path}, {"bytes", item.bytes}});
    return {{"files", group.files}, {"bytes", group.bytes}, {"first", std::move(first)}};
}

}

Review review(const Actor& actor, const uint32_t vaultId, const Names& names) {
    return look(actor, engineFor(actor, vaultId), names);
}

Review confirm(const Actor& actor, const uint32_t vaultId, const std::string& plan, const Names& names) {
    const auto engine = engineFor(actor, vaultId);
    auto shown = look(actor, engine, names);
    if (!shown.hold) return shown;   // somebody else did
    if (plan != shown.plan)
        throw Refused("mirror_plan_changed", "what would happen to the bucket has changed since that list was made: look at "
                                             "it again before you confirm it");
    if (!db::query::sync::Policy::confirmMirror(vaultId, *shown.hold))
        throw Conflict("the vault's sync settings were changed meanwhile: look at the list again");
    const auto stored = db::query::sync::Policy::getSync(vaultId);
    {
        std::unique_lock lock(engine->mutex);
        engine->sync = stored;
    }
    if (const auto& controller = runtime::Deps::get().syncController) controller->refreshEngines();
    audit::record({.action = "vault.sync.mirror.confirm", .outcome = audit::Outcome::Success, .actor_id = actor->id,
                   .actor = actor->name(), .vault_id = vaultId,
                   .details = {{"was", shown.was.value_or("")}, {"deletes", shown.deletes.files},
                               {"replaces", shown.replaces.files}, {"sends", shown.sends.files}, {"plan", shown.plan}}},
                  fmt::format("[ops::mirror_direction] {} confirmed that vault {} mirrors one way: {} object(s) to delete, {} to "
                              "replace, {} file(s) to send", actor->name(), vaultId, shown.deletes.files, shown.replaces.files,
                              shown.sends.files));
    shown.hold.reset();
    return shown;
}

Hold holdFor(const std::shared_ptr<storage::CloudEngine>& engine) {
    if (!engine || engine->remotes().size() != 1) return Hold::None;   // several: the vault's own list is the truth already
    // Under readable names only a list from the provider says what else is there.
    if (!engine->opaqueLayout() && !db::query::sync::RemoteObjectIndex::listed(engine->remotes().front()->ref()).at)
        return Hold::Bucket;
    return planned(engine, Hold::Bucket).second ? Hold::Bucket : Hold::None;
}

nlohmann::json toJson(const Review& r) {
    const auto text = [](const std::optional<std::string>& t) { return t ? nlohmann::json(*t) : nlohmann::json(nullptr); };
    return {{"vault_id", r.vault_id}, {"vault_name", r.vault_name}, {"hold", text(r.hold)}, {"was", text(r.was)},
            {"deletes", toJson(r.deletes)}, {"replaces", toJson(r.replaces)}, {"sends", toJson(r.sends)},
            {"names_hidden", r.names_hidden},
            {"listed_at", r.listed_at ? nlohmann::json(*r.listed_at) : nlohmann::json(nullptr)}, {"plan", r.plan}};
}

}
