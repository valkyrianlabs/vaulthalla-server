#include "ops/Hybrid.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/vault/Vault.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/FsLocalCost.hpp"
#include "ops/MirrorDirection.hpp"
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
#include "storage/s3/Archive.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "sync/Controller.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/vault_manifest/Replicas.hpp"
#include "vault/LocalSpaceMover.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <utility>

namespace vh::ops::hybrid {

namespace hybrid_detail {

namespace space = vh::vault::local_space;
namespace cost = vh::ops::fs::local::cost;
using Settings = db::query::fs::LocalSpace;
using sync::model::RemotePolicy;
using Strategy = RemotePolicy::Strategy;
using Elsewhere = storage::CloudEngine::Elsewhere;
using VaultPerm = rbac::permission::admin::VaultPermissions;
using SyncConfigPerm = rbac::permission::vault::sync::SyncConfigPermissions;
using EnginePtr = std::shared_ptr<storage::CloudEngine>;
using FilePtr = std::shared_ptr<vh::fs::model::File>;

constexpr const char* kUnavailable = "hybrid_unavailable";
constexpr const char* kInCloud = "hybrid_files_in_cloud";

EnginePtr engineOf(const uint32_t vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    auto engine = std::dynamic_pointer_cast<storage::CloudEngine>(manager ? manager->getEngine(vaultId) : nullptr);
    return engine && engine->vault && !engine->remotes().empty() ? engine : nullptr;
}

EnginePtr engineFor(const Actor& actor, const uint32_t vaultId) {
    requireActor(actor);
    const auto vault = db::query::vault::Vault::getVault(vaultId);
    const auto may = [&](const VaultPerm perm) {
        return vault && rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = perm, .vault = vault});
    };
    if (may(VaultPerm::View)) vh::mirror::access::refuseIfHeld(vaultId, "vault.sync.hybrid");
    if (!may(VaultPerm::Edit)) throw Denied("you do not have permission to edit this vault");
    if (!rbac::resolver::Vault::has<SyncConfigPerm>({.user = actor, .permission = SyncConfigPerm::Edit, .vault_id = vaultId}))
        throw Denied("you do not have permission to change this vault's sync settings");
    auto engine = engineOf(vaultId);
    if (!engine)
        throw Invalid("vault " + vault->name + " has no bucket, so all of it is on this server's disk. Add one first (vh vault "
                      "remote attach)");
    return engine;
}

std::vector<FilePtr> filesOf(const uint32_t vaultId) {
    auto files = db::query::fs::File::listFilesInDir(vaultId, "/", true);
    std::erase_if(files, [](const FilePtr& f) { return !f || f->size_bytes == 0 || vh::fs::isUploadStagingName(f->name); });
    return files;
}

// Why the vault can't become hybrid now: a code and a sentence. By the strategy it has.
std::optional<std::pair<std::string, std::string>> refusal(const storage::CloudEngine& engine, const RemotePolicy& policy) {
    const auto id = engine.vault->id;
    if (!engine.opaqueLayout())
        return std::pair{kUnavailable, "the bucket of vault " + engine.vault->name + " holds its files under their own names, where "
                                       "other programs can change or delete them. The strategy hybrid needs a vault that encrypts "
                                       "what it uploads"};
    if (sync::replicas::replicated(id))
        return std::pair{"vault_replicated", "other servers write to the bucket of vault " + engine.vault->name + " too. In a "
                                             "hybrid vault this server alone decides what is in the bucket: use sync or cache"};
    if (policy.mirror_hold != RemotePolicy::MirrorHold::None)
        return std::pair{kUnavailable, "vault " + engine.vault->name + " is a mirror that still waits for a confirmation: look at "
                                       "that first (vh vault sync mirror " + std::to_string(id) + ")"};
    if (const auto open = db::query::sync::Conflict::openForVault(id).size())
        return std::pair{"hybrid_conflicts", fmt::format("vault {} has {} open sync conflict(s), and a hybrid vault has none: decide "
                                                         "them first (vh sync conflicts)", engine.vault->name, open)};
    return std::nullopt;
}

struct Look {
    Review review;
    std::vector<uint32_t> hiddenCloud;   // stored in the cloud as proposed, though the caller doesn't see them
};

Look look(const Actor& actor, const EnginePtr& engine) {
    const auto policy = engine->remote_policy();
    const auto id = engine->vault->id;
    Look out;
    auto& r = out.review;
    r.vault_id = id;
    r.vault_name = engine->vault->name;
    r.from = to_string(policy->strategy);
    if (policy->strategy == Strategy::Hybrid) return out;
    if (const auto why = refusal(*engine, *policy)) {
        r.refused_code = why->first;
        r.refused = why->second;
        return out;
    }
    if (!policy->serverDecides()) r.conflict_policy = to_string(policy->conflict_policy);
    r.limit = Settings::limit(id);

    struct Seen {
        Entry entry;
        bool visible{true};
        cost::Reading reading;
    };
    std::map<std::string, Seen> all;
    const auto& cache = runtime::Deps::get().fsCache;
    const auto root = cache->getEntry(engine->vaultPathToFusePath("/"));
    if (!root) throw NotFound("vault " + engine->vault->name + " has no root folder here");
    const PathVisibility visibility(actor, engine);
    cost::ArchivedConditions conditions;
    for (const auto& entry : cache->listDir(root->id, false)) {
        if (!entry || entry->isSymlink() || vh::fs::isUploadStagingName(entry->name)) continue;
        const auto path = space::topOf(entry->path).string();
        auto& seen = all[path];
        seen.entry = {.id = entry->id, .path = path, .folder = entry->isDirectory()};
        seen.visible = visibility.sees(entry->isDirectory() ? "directory" : "file", entry->id, root->id, path);
        for (const auto& tier : cost::archiveTiersAt(*engine, path)) {
            seen.entry.archives = true;
            conditions.of(tier);
        }
    }
    const auto indexed = vault::remotes::indexReadOnce();
    for (const auto& f : filesOf(id)) {
        const auto it = all.find(space::topOf(f->path).string());
        if (it == all.end()) continue;
        auto& entry = it->second.entry;
        const auto size = space::sealedSize(*f);
        entry.files.add(size);
        if (engine->onDisk(f)) {
            entry.here.add(size);
            continue;
        }
        const auto [where, remote] = engine->elsewhere(*f, nullptr, indexed, false);
        if (where == Elsewhere::Readable) {
            it->second.reading.add(*remote, size);
        } else if (where == Elsewhere::Archived) {
            entry.archives = true;
            entry.archived.add(size);
            for (const auto& copy : engine->currentCopies(*f, indexed)) conditions.of(copy);
        }
    }
    r.archived_conditions = std::move(conditions.lines);

    std::string text = fmt::format("{}|{}|{}\n", id, r.from, r.limit.value_or(0));
    for (auto& [path, seen] : all) {
        auto& entry = seen.entry;
        entry.cloud = entry.files.files && !entry.here.files;
        r.asks = r.asks || entry.here.files < entry.files.files;
        text += fmt::format("{}|{}\n", entry.id, entry.cloud);
        if (!seen.visible) {
            ++r.hidden;
            if (entry.cloud) out.hiddenCloud.push_back(entry.id);
            continue;
        }
        entry.fetch_cost = seen.reading.total();
        if (r.currency.empty()) r.currency = seen.reading.currency;
        if (!r.unpriced) r.unpriced = seen.reading.unpriced;
        r.entries.push_back(std::move(entry));
    }
    // "Keep on server" of a top-level entry is what storing it on disk is; anything else has no place in a hybrid vault.
    for (const auto& pin : Settings::pins(id)) {
        const auto top = space::topOf(pin.path);
        const bool deeper = top != pin.path.lexically_normal();
        if (pin.setting == Settings::Setting::Keep && !deeper) continue;
        text += fmt::format("{}|{}\n", pin.entry_id, pin.setting == Settings::Setting::Keep);
        r.asks = true;
        if (const auto it = all.find(top.string()); it == all.end() || it->second.visible)
            r.settings.push_back({.path = pin.path.string(), .keep = pin.setting == Settings::Setting::Keep});
    }
    r.asks = r.asks || r.limit;
    r.plan = storage::s3::curl::sha256Hex(text).substr(0, 12);
    return out;
}

// The vault's engine goes by what is stored from now on.
void push(const EnginePtr& engine) {
    const auto stored = db::query::sync::Policy::getSync(engine->vault->id);
    {
        std::unique_lock lock(engine->mutex);
        engine->sync = stored;
    }
    if (const auto& controller = runtime::Deps::get().syncController) controller->refreshEngines();
}

// What isn't on this disk, by top-level entry, and what bringing it here takes. Empty: all of it is here.
std::string awayText(const storage::CloudEngine& engine) {
    std::map<std::string, Count> away;
    Count all, archived;
    cost::Reading reading;
    const auto indexed = vault::remotes::indexReadOnce();
    for (const auto& f : filesOf(engine.vault->id)) {
        if (engine.onDisk(f)) continue;
        const auto size = space::sealedSize(*f);
        all.add(size);
        away[space::topOf(f->path).string()].add(size);
        const auto [where, remote] = engine.elsewhere(*f, nullptr, indexed, false);
        if (where == Elsewhere::Readable) reading.add(*remote, size);
        else if (where == Elsewhere::Archived) archived.add(size);
    }
    if (!all.files) return {};
    const auto text = [](const Count& c) { return fmt::format("{} file(s), {}", c.files, vh::fs::ops::bytesToSize(c.bytes)); };
    std::string list;
    std::size_t named = 0;
    for (const auto& [path, count] : away) {
        if (++named > 10) {
            list += fmt::format("; and {} more", away.size() - 10);
            break;
        }
        list += (list.empty() ? "" : "; ") + path + " (" + text(count) + ")";
    }
    std::string out = text(all) + " of vault " + engine.vault->name + " are only in its bucket: " + list + ". ";
    out += "Store them on disk first (vh fs store " + std::to_string(engine.vault->id) + " <path> disk), which downloads them";
    if (const auto price = reading.total()) out += " for about " + *price + " " + reading.currency + " at list prices";
    else if (reading.unpriced) out += " (what that costs isn't known: " + *reading.unpriced + ")";
    out += fmt::format(". The vault may store {} more on this server", vh::fs::ops::bytesToSize(engine.freeSpace()));
    if (archived.files)
        out += ". " + text(archived) + " of them are archived and need a restore first, which takes hours and is billed (vh fs restore)";
    return out;
}

}

Review review(const Actor& actor, const uint32_t vaultId) {
    namespace d = hybrid_detail;
    return d::look(actor, d::engineFor(actor, vaultId)).review;
}

Review convert(const Actor& actor, const uint32_t vaultId, const Ask& ask) {
    namespace d = hybrid_detail;
    const auto engine = d::engineFor(actor, vaultId);
    auto [shown, inCloud] = d::look(actor, engine);
    if (shown.from == "hybrid") return shown;
    if (shown.refused) throw Refused(shown.refused_code, *shown.refused);
    if (shown.plan != ask.plan)
        throw Refused("hybrid_plan_changed", "the vault has changed since that list was made: look at it again before you go ahead");
    for (const auto& [path, cloud] : ask.cloud) {
        const auto it = std::ranges::find(shown.entries, path, &Entry::path);
        if (it == shown.entries.end()) throw Invalid(path + " is no top-level file or folder of vault " + shown.vault_name);
        it->cloud = cloud;
    }
    bool archives = false;
    for (const auto& entry : shown.entries) {
        if (!entry.cloud) continue;
        inCloud.push_back(entry.id);
        archives = archives || entry.archives;
    }
    if (archives && !ask.archived_ok)
        throw NeedsConfirmation("archived_only", "The bucket archives files that are to be stored there only: opening one takes a "
                                                 "restore first, which takes hours and is billed. Add --archived-ok if that is "
                                                 "what you want");
    if (const auto holds = d::refusal(*engine, *engine->remote_policy())) throw Refused(holds->first, holds->second);
    if (mirror_direction::holdFor(engine) != d::RemotePolicy::MirrorHold::None)
        throw Refused(d::kUnavailable, "the bucket of vault " + shown.vault_name + " holds changes that this server hasn't taken "
                                       "over yet: let a sync finish first (vh vault sync " + std::to_string(vaultId) + ")");

    const auto policy = std::make_shared<d::RemotePolicy>(*engine->remote_policy());
    policy->strategy = d::Strategy::Hybrid;
    policy->conflict_policy = d::RemotePolicy::ConflictPolicy::KeepLocal;
    const auto still = d::space::holdFiles(vaultId);   // nothing leaves this disk by the old settings meanwhile
    db::query::vault::Vault::updateVaultSync(policy, vault::model::VaultType::S3, [&](pqxx::work& txn) {
        d::Settings::becomeHybrid(txn, vaultId, inCloud, archives ? std::make_optional(actor->id) : std::nullopt);
    });
    d::push(engine);
    audit::record({.action = "vault.sync.hybrid.convert", .outcome = audit::Outcome::Success, .actor_id = actor->id,
                   .actor = actor->name(), .vault_id = vaultId,
                   .details = {{"from", shown.from}, {"in_cloud", inCloud.size()}, {"settings_ended", shown.settings.size()},
                               {"limit_ended", shown.limit.has_value()}, {"archived_ok", archives}}},
                  fmt::format("[ops::hybrid] {} made vault {} hybrid (it was {}): {} top-level entries in the cloud{}",
                              actor->name(), vaultId, shown.from, inCloud.size(), archives ? ", archived copies accepted" : ""));
    d::space::Mover::instance()->wake(vaultId);
    shown.from = "hybrid";
    return shown;
}

void writePolicy(const uint32_t vaultId, const vault::model::VaultType type, const sync::model::Policy& before,
                 const std::shared_ptr<sync::model::Policy>& after) {
    namespace d = hybrid_detail;
    const auto* was = dynamic_cast<const d::RemotePolicy*>(&before);
    const auto* now = dynamic_cast<const d::RemotePolicy*>(after.get());
    const bool wasHybrid = was && was->strategy == d::Strategy::Hybrid, isHybrid = now && now->strategy == d::Strategy::Hybrid;
    if (wasHybrid == isHybrid) return db::query::vault::Vault::updateVaultSync(after, type);

    const auto engine = d::engineOf(vaultId);
    if (!engine) throw Invalid("the strategy hybrid is for vaults with a bucket");
    // Nothing leaves this disk between the look at it and the change.
    const auto still = d::space::holdFiles(vaultId);
    if (isHybrid) {
        if (const auto why = d::refusal(*engine, *was)) throw Refused(why->first, why->second);
        // Nobody has anything to choose where every file is on this disk and nothing is set.
        const auto files = d::filesOf(vaultId);
        const auto away = std::ranges::count_if(files, [&](const d::FilePtr& f) { return !engine->onDisk(f); });
        const auto pins = d::Settings::pins(vaultId);
        const bool ends = std::ranges::any_of(pins, [](const auto& p) {
            return p.setting != d::Settings::Setting::Keep || d::space::topOf(p.path) != p.path.lexically_normal();
        });
        if (away || ends || d::Settings::limit(vaultId))
            throw Refused("hybrid_needs_review", fmt::format(
                "{}: vh vault sync hybrid {} shows what of vault {} is stored where, and what ends",
                away ? std::to_string(away) + " file(s) aren't on this server's disk" : "settings for this server's disk end",
                vaultId, engine->vault->name));
        if (mirror_direction::holdFor(engine) != d::RemotePolicy::MirrorHold::None)
            throw Refused(d::kUnavailable, "the bucket of vault " + engine->vault->name + " holds changes that this server hasn't "
                                           "taken over yet: let a sync finish first (vh vault sync " + std::to_string(vaultId) + ")");
        return db::query::vault::Vault::updateVaultSync(after, type, [&](pqxx::work& txn) {
            d::Settings::becomeHybrid(txn, vaultId, {}, std::nullopt);
        });
    }
    const bool cache = now && now->strategy == d::Strategy::Cache;
    if (!cache)
        if (const auto away = d::awayText(*engine); !away.empty())
            throw Refused(d::kInCloud, "with the strategy " + to_string(now->strategy) + " every file is on this server's disk, and " + away);
    db::query::vault::Vault::updateVaultSync(after, type, [&](pqxx::work& txn) { d::Settings::leaveHybrid(txn, vaultId, cache); });
}

void refuseLeavingBucket(const uint32_t vaultId) {
    namespace d = hybrid_detail;
    const auto engine = d::engineOf(vaultId);
    if (!engine || engine->remote_policy()->strategy != d::Strategy::Hybrid) return;
    if (const auto away = d::awayText(*engine); !away.empty())
        throw Refused(d::kInCloud, "a vault can't change its bucket while files are nowhere else: " + away +
                                   ". Or add the new bucket beside this one (vh vault remote add)");
}

nlohmann::json toJson(const Review& r) {
    const auto text = [](const std::string& t) { return t.empty() ? nlohmann::json(nullptr) : nlohmann::json(t); };
    const auto count = [](const Count& c) { return nlohmann::json{{"files", c.files}, {"bytes", c.bytes}}; };
    auto entries = nlohmann::json::array();
    for (const auto& e : r.entries)
        entries.push_back({{"path", e.path}, {"folder", e.folder}, {"files", count(e.files)}, {"on_disk", count(e.here)},
                           {"archived", count(e.archived)}, {"store", e.cloud ? "cloud" : "disk"}, {"archives", e.archives},
                           {"fetch_cost", e.fetch_cost ? nlohmann::json(*e.fetch_cost) : nlohmann::json(nullptr)}});
    auto settings = nlohmann::json::array();
    for (const auto& s : r.settings) settings.push_back({{"path", s.path}, {"keep", s.keep}});
    return {{"vault_id", r.vault_id}, {"vault_name", r.vault_name}, {"from", r.from},
            {"refused", r.refused ? nlohmann::json{{"code", r.refused_code}, {"text", *r.refused}} : nlohmann::json(nullptr)},
            {"entries", std::move(entries)}, {"hidden", r.hidden}, {"settings", std::move(settings)},
            {"limit_bytes", r.limit ? nlohmann::json(*r.limit) : nlohmann::json(nullptr)},
            {"conflict_policy", text(r.conflict_policy)}, {"asks", r.asks},
            {"archived_conditions", r.archived_conditions}, {"currency", text(r.currency)},
            {"unpriced", r.unpriced ? nlohmann::json(*r.unpriced) : nlohmann::json(nullptr)}, {"plan", r.plan}};
}

}
