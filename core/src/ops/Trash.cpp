#include "ops/Trash.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryAccess.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/permission/vault/sync/Config.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Action.hpp"
#include "trash/Hold.hpp"
#include "trash/Purge.hpp"
#include "trash/Restore.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <unordered_map>
#include <utility>

namespace vh::ops::trash {

namespace trash_detail {

using Q = vh::db::query::fs::Trash;
using Action = vh::rbac::permission::vault::FilesystemAction;
using ConfigPerm = vh::rbac::permission::vault::sync::SyncConfigPermissions;
using Gate = vh::ops::recovery::access::Gate;
using EnginePtr = std::shared_ptr<vh::storage::Engine>;
namespace pricing = vh::storage::s3::pricing;

constexpr int64_t kDay = 24 * 3600;

EnginePtr engineFor(const Actor& actor, const uint32_t vaultId) {
    requireActor(actor);
    const auto& manager = vh::runtime::Deps::get().storageManager;
    auto engine = manager ? manager->getEngine(vaultId) : nullptr;
    if (!engine || !engine->vault) throw NotFound("no storage engine for vault " + std::to_string(vaultId));
    return engine;
}

bool may(const Actor& actor, const uint32_t vaultId, const ConfigPerm permission) {
    return vh::rbac::resolver::Vault::has<ConfigPerm>({.user = actor, .permission = permission, .vault_id = vaultId});
}

std::string words(const int64_t seconds) {
    const auto count = [](const int64_t n, const char* unit) { return fmt::format("{} {}{}", n, unit, n == 1 ? "" : "s"); };
    if (seconds >= 2 * kDay && seconds % kDay == 0) return count(seconds / kDay, "day");
    if (seconds >= 3600 && seconds % 3600 == 0) return count(seconds / 3600, "hour");
    return count((seconds + 59) / 60, "minute");
}

std::string warningFor(const vh::trash::Keep& k) {
    const auto time = k.time.count();
    if (time >= kDay) return {};
    if (time == 0)
        return "This vault has no trash. What is deleted or replaced is gone at once, here and in its buckets, and only a "
               "backup, a snapshot or an earlier version can bring it back";
    return "A deleted or replaced file can be brought back for only " + words(time) + ". After that it is gone, here and in the "
           "vault's buckets";
}

Keep viewOf(const vh::storage::Engine& engine, const vh::trash::Keep& k) {
    Keep out{.seconds = k.time.count(), .setting = k.setting, .server_seconds = k.server.count(),
             .least_seconds = k.floor ? vh::trash::kFloor.count() : 0, .warning = {}, .managed_by = std::nullopt};
    if (vh::mirror::access::held(engine.vault->id))
        out.managed_by = "This vault is a copy of another server's. That server decides how long a file stays in the trash, and "
                         "files are restored there";
    else out.warning = warningFor(k);
    return out;
}

Keep keepOf(const vh::storage::Engine& engine) { return viewOf(engine, vh::trash::keepOf(engine)); }

struct Seen {
    std::vector<Q::Row> rows;
    std::map<uint32_t, Q::Row> byId;
};

// What waits and the caller may see, the newest first.
Seen visible(const EnginePtr& engine, Gate& gate) {
    Seen out;
    for (auto& row : Q::waiting(engine->vault->id)) {
        if (!gate.allows(row->path.generic_string(), Action::Lookup)) continue;
        out.byId.emplace(row->id, row);
        out.rows.push_back(std::move(row));
    }
    return out;
}

std::vector<Q::Row> named(const Seen& seen, const std::vector<uint32_t>& ids) {
    if (ids.empty()) throw Invalid("name at least one file of the trash by its id");
    if (ids.size() > kMaxNamed) throw Invalid(fmt::format("at most {} files at a time", kMaxNamed));
    std::vector<Q::Row> out;
    for (const auto id : std::set<uint32_t>(ids.begin(), ids.end())) {
        const auto it = seen.byId.find(id);
        if (it == seen.byId.end()) throw NotFound("nothing with id " + std::to_string(id) + " in this vault's trash");
        out.push_back(it->second);
    }
    return out;
}

bool isUnder(const std::string& path, const std::string& folder) {
    return folder == "/" || path == folder || path.starts_with(folder + "/");
}

std::optional<vh::storage::s3::provider::StorageTier> tierOf(const vh::storage::Remote& remote, const std::string& storageClass) {
    if (!remote.providerProfile()) return std::nullopt;
    for (const auto& tier : remote.providerProfile()->storageTiers())
        if (tier.wire_class == storageClass) return tier;
    return std::nullopt;
}

std::optional<std::string> downloadCost(const vh::storage::Remote& remote, const uint64_t bytes, Listing& listing) {
    vh::sync::model::S3CostEstimate planned;
    planned.get_requests = 1;
    planned.planned_body_download_bytes = bytes;
    const auto price = pricing::estimatePlannedS3Sync(remote, planned, {.mode = pricing::PriceEstimateMode::BudgetConservative});
    if (!price.available) {
        if (!listing.unpriced) listing.unpriced = price.unavailable_reason;
        return std::nullopt;
    }
    listing.currency = price.currency;
    return price.estimated_cost;
}

void describeSource(Item& item, const vh::storage::Engine& engine, const vh::fs::model::file::Trashed& row, Listing& listing) {
    const auto source = vh::trash::sourceOf(engine, row);
    item.content = source.here ? "here" : !source.bucket ? "gone" : source.archived.empty() ? "bucket" : "archived";
    if (!source.bucket) return;
    item.bucket = source.bucket->row().name;
    if (!source.archived.empty()) {
        if (const auto tier = tierOf(*source.bucket, source.archived))
            item.conditions = vh::storage::s3::provider::tierConditions(*tier);
        return;
    }
    if (!source.stays_in_bucket) item.cost = downloadCost(*source.bucket, row.size_bytes, listing);
}

// Which of these a bucket bills for longer than they have been there: ending their time in the trash doesn't save that.
std::string earlyDeletion(const vh::storage::Engine& engine, const std::vector<Q::Row>& rows) {
    const auto* cloud = dynamic_cast<const vh::storage::CloudEngine*>(&engine);
    if (!cloud) return {};
    std::map<std::string, std::pair<unsigned int, uint64_t>> classes;   // days, files
    for (const auto& row : rows) {
        if (row->content_of || (cloud->opaqueLayout() && !row->object_uid)) continue;
        const auto key = cloud->objectKeyOf(*row);
        for (const auto& remote : cloud->remotes()) {
            const auto indexed = vh::db::query::sync::RemoteObjectIndex::getFile(remote->ref(), key);
            if (!indexed || !indexed->remote_storage_class || !vh::trash::isObjectOf(*cloud, *row, *indexed)) continue;
            const auto tier = tierOf(*remote, *indexed->remote_storage_class);
            if (!tier || !tier->minimum_storage_duration_days) continue;
            auto& [days, files] = classes[*indexed->remote_storage_class];
            days = *tier->minimum_storage_duration_days;
            ++files;
        }
    }
    std::string out;
    for (const auto& [name, c] : classes)
        out += fmt::format(" {} of them {} stored as {}, which is billed for at least {} days: whatever is left of that is charged "
                           "when it is deleted.", c.second, c.second == 1 ? "is" : "are", name, c.first);
    return out;
}

void record(const Actor& actor, const EnginePtr& engine, const char* action, nlohmann::json details, const std::string& text) {
    vh::audit::record({.action = action, .actor_id = actor->id, .actor = actor->name(), .vault_id = engine->vault->id,
                       .entry_id = std::nullopt, .details = std::move(details)}, "[trash] " + actor->name() + " " + text);
}

template <class T>
nlohmann::json orNull(const std::optional<T>& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); }

}

Keep keep(const Actor& actor, const uint32_t vaultId) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (!d::may(actor, vaultId, d::ConfigPerm::View)) throw Denied("you do not have permission to view this vault's settings");
    return d::keepOf(*engine);
}

Keep setKeep(const Actor& actor, const uint32_t vaultId, const std::optional<int64_t> seconds, const bool confirm) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (!d::may(actor, vaultId, d::ConfigPerm::Edit)) throw Denied("you do not have permission to change this vault's settings");
    vh::mirror::access::refuseIfHeld(vaultId, "trash.keep.set");
    const auto before = vh::trash::keepOf(*engine);
    if (seconds && (*seconds < 0 || *seconds > vh::trash::kLongest.count()))
        throw Invalid(fmt::format("a file can stay in the trash for up to {}", d::words(vh::trash::kLongest.count())));
    if (seconds && before.floor && *seconds < vh::trash::kFloor.count())
        throw Invalid("In this vault, changes in a bucket can replace or remove files by themselves. Its trash keeps them for at "
                      "least an hour");
    const auto after = vh::trash::keepWith(*engine, seconds);
    if (after.time < before.time) {
        if (!confirm) {
            const auto text = d::warningFor(after);
            throw NeedsConfirmation(KEEP_CONFIRM, (text.empty() ? "Files will stay in the trash for " + d::words(after.time.count()) +
                                                                      " instead of " + d::words(before.time.count())
                                                                : text) +
                                                      ". Files that have been in it for longer go with the next sync.");
        }
        auth::stepup::require(auth::stepup::Family::DataDestroy, "trash.keep.set:" + std::to_string(vaultId));
    }
    d::Q::setKeep(vaultId, seconds, actor->id);
    d::record(actor, engine, "trash.keep.set",
              {{"seconds", d::orNull(seconds)}, {"previous", d::orNull(before.setting)}},
              fmt::format("set the time in the trash of vault {}: {} -> {} seconds", vaultId, before.time.count(),
                          after.time.count()));
    return d::viewOf(*engine, after);
}

Listing list(const Actor& actor, const uint32_t vaultId, const Ask& ask) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    d::Gate gate(actor, engine);
    const auto under = ask.under ? std::make_optional(vh::ops::recovery::access::normalize(*ask.under)) : std::nullopt;
    if (!gate.allows(under.value_or("/"), d::Action::Lookup, true)) throw Denied("Permission denied: " + under.value_or("/"));

    Listing out{.keep = d::keepOf(*engine)};
    out.here_bytes = d::Q::usage(vaultId).here_bytes;
    const auto now = std::time(nullptr);
    const auto limit = std::clamp<std::size_t>(ask.limit, 1, kPage);
    std::vector<d::Q::Row> page;
    for (const auto& row : d::visible(engine, gate).rows) {
        if (under && !d::isUnder(row->path.generic_string(), *under)) continue;
        ++out.files;
        out.bytes += row->size_bytes;
        if (ask.before && row->id >= *ask.before) continue;
        if (page.size() < limit) page.push_back(row);
        else if (!out.next) out.next = page.back()->id;
    }
    std::vector<uint32_t> accounts;
    for (const auto& row : page)
        if (row->trashed_by && row->cause != "sync") accounts.push_back(static_cast<uint32_t>(row->trashed_by));
    const auto names = d::Q::accountNames(accounts);
    for (const auto& row : page) {
        Item item{.id = row->id, .path = row->path.generic_string(), .name = row->path.filename().string(),
                  .size_bytes = row->size_bytes, .trashed_at = row->trashed_at, .trashed_by = std::nullopt, .cause = row->cause,
                  .seconds_left = std::nullopt, .name_in_use = gate.exists(row->path.generic_string()), .earlier_content = row->content_of.has_value(),
                  .file = {}, .content = {}, .bucket = {}, .cost = {}, .conditions = {}};
        if (const auto it = names.find(static_cast<uint32_t>(row->trashed_by)); it != names.end() && row->cause != "sync") item.trashed_by = it->second;
        else if (row->cause != "sync") item.trashed_by = row->trashed_by_name;
        if (!out.keep.managed_by)
            item.seconds_left = std::max<int64_t>(0, out.keep.seconds - std::max<int64_t>(0, now - row->held_since));
        if (const auto file = vh::trash::fileOf(*row); file && gate.allows(file->path.generic_string(), d::Action::Lookup))
            item.file = file->path.generic_string();
        d::describeSource(item, *engine, *row, out);
        out.items.push_back(std::move(item));
    }
    return out;
}

RestoreReport restore(const Actor& actor, const uint32_t vaultId, const std::vector<uint32_t>& ids,
                      const bool inPlace) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    d::Gate gate(actor, engine);
    const auto rows = d::named(d::visible(engine, gate), ids);
    vh::mirror::access::refuseIfHeld(vaultId, "trash.restore");

    RestoreReport out;
    const auto begun = std::chrono::steady_clock::now();
    for (const auto& row : rows) {
        if (!out.files.empty() && std::chrono::steady_clock::now() - begun > std::chrono::seconds(kMaxRestoreSeconds)) {
            out.left.push_back(row->id);
            continue;
        }
        RestoreReport::One one{.id = row->id, .path = row->path.generic_string(), .restored_to = {}, .in_place = false, .archived = {}, .error = {}};
        try {
            const auto into = inPlace ? vh::trash::fileOf(*row) : nullptr;
            if (into) {
                const auto at = into->path.generic_string();
                if (!gate.allows(at, d::Action::Lookup) || !gate.allows(at, d::Action::Overwrite))
                    throw Denied("you may not replace what " + one.path + " holds now");
            } else if (!gate.allows(one.path, d::Action::Write)) throw Denied("you may not create " + one.path);
            for (auto folder = row->path.parent_path(); !into && folder != "/" && !folder.empty() && !gate.exists(folder.generic_string());
                 folder = folder.parent_path())
                if (!gate.allows(folder.generic_string(), d::Action::Touch, true))
                    throw Denied("you may not create the folder " + folder.generic_string());
            const auto back = into ? vh::trash::putBack(engine, *row, *into, actor) : vh::trash::restore(engine, *row, actor);
            one.restored_to = back.path.generic_string();
            one.in_place = back.in_place;
            if (!back.archived.empty()) one.archived = back.archived;
            ++out.restored;
            vh::audit::record({.action = "trash.restore", .actor_id = actor->id, .actor = actor->name(), .vault_id = vaultId,
                               .entry_id = back.id, .details = {{"trash_id", row->id}, {"renamed", back.renamed}, {"in_place", back.in_place}}},
                              fmt::format("[trash] {} restored trash entry {} of vault {} as entry {}", actor->name(), row->id,
                                          vaultId, back.id));
        } catch (const std::exception& e) {
            one.error = e.what();
            ++out.failed;
            vh::log::Registry::storage()->warn("[Trash] Vault {}: trash entry {} was not restored: {}", vaultId, row->id, e.what());
        }
        out.files.push_back(std::move(one));
    }
    if (out.restored)
        if (const auto& controller = vh::runtime::Deps::get().syncController) controller->requestSync(vaultId);
    return out;
}

EmptyReport empty(const Actor& actor, const uint32_t vaultId, const EmptyAsk& ask) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (ask.all != ask.ids.empty()) throw Invalid("name the files to delete, or ask for all of them");
    d::Gate gate(actor, engine);
    const auto seen = d::visible(engine, gate);
    auto rows = ask.all ? seen.rows : d::named(seen, ask.ids);
    vh::mirror::access::refuseIfHeld(vaultId, "trash.empty");

    EmptyReport out;
    if (ask.all) {
        out.kept = std::erase_if(rows, [&](const d::Q::Row& r) { return !gate.allows(r->path.generic_string(), d::Action::Delete); });
        if (rows.empty()) return out;
    } else {
        for (const auto& row : rows)
            if (!gate.allows(row->path.generic_string(), d::Action::Delete))
                throw Denied("you may not delete " + row->path.generic_string());
    }
    std::vector<uint32_t> ids;
    std::map<uint32_t, uint64_t> bytes;
    uint64_t total = 0;
    for (const auto& row : rows) {
        ids.push_back(row->id);
        bytes.emplace(row->id, row->size_bytes);
        total += row->size_bytes;
    }
    if (!ask.confirm)
        throw NeedsConfirmation(EMPTY_CONFIRM,
                                (rows.size() == 1 ? "Delete " + rows.front()->path.generic_string() + " for good"
                                                  : fmt::format("Delete {} files ({}) for good", rows.size(),
                                                                vh::fs::ops::bytesToSize(total))) +
                                    ", here and in the vault's buckets? They can't be brought back from the trash after that." +
                                    d::earlyDeletion(*engine, rows));
    auth::stepup::require(auth::stepup::Family::DataDestroy, "trash.empty:" + std::to_string(vaultId));

    for (const auto id : vh::trash::empty(*engine, ids, d::Q::Why::Person)) {
        ++out.files;
        out.bytes += bytes[id];
    }
    d::record(actor, engine, "trash.empty", {{"files", out.files}, {"bytes", out.bytes}, {"all", ask.all}},
              fmt::format("deleted {} file(s) of the trash of vault {} for good", out.files, vaultId));
    if (out.files)
        if (const auto& controller = vh::runtime::Deps::get().syncController) controller->requestSync(vaultId);
    return out;
}

nlohmann::json toJson(const Keep& k) {
    namespace d = trash_detail;
    return {{"seconds", k.seconds}, {"setting_seconds", d::orNull(k.setting)}, {"server_seconds", k.server_seconds},
            {"least_seconds", k.least_seconds},
            {"warning", k.warning.empty() ? nlohmann::json(nullptr) : nlohmann::json(k.warning)},
            {"managed_by", d::orNull(k.managed_by)}};
}

nlohmann::json toJson(const Listing& l) {
    namespace d = trash_detail;
    auto items = nlohmann::json::array();
    for (const auto& i : l.items)
        items.push_back({{"id", i.id}, {"path", i.path}, {"name", i.name}, {"size_bytes", i.size_bytes},
                         {"trashed_at", vh::db::encoding::timestampToString(i.trashed_at)}, {"trashed_by", d::orNull(i.trashed_by)},
                         {"cause", i.cause}, {"seconds_left", d::orNull(i.seconds_left)}, {"name_in_use", i.name_in_use},
                         {"earlier_content", i.earlier_content}, {"file", d::orNull(i.file)}, {"content", i.content}, {"bucket", d::orNull(i.bucket)}, {"cost", d::orNull(i.cost)},
                         {"conditions", i.conditions}});
    return {{"keep", toJson(l.keep)}, {"files", l.files}, {"bytes", l.bytes}, {"here_bytes", l.here_bytes},
            {"items", std::move(items)}, {"next", d::orNull(l.next)},
            {"currency", l.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(l.currency)},
            {"unpriced", d::orNull(l.unpriced)}};
}

nlohmann::json toJson(const RestoreReport& r) {
    namespace d = trash_detail;
    auto files = nlohmann::json::array();
    for (const auto& f : r.files)
        files.push_back({{"id", f.id}, {"path", f.path}, {"restored_to", d::orNull(f.restored_to)}, {"in_place", f.in_place},
                         {"archived", d::orNull(f.archived)}, {"error", d::orNull(f.error)}});
    return {{"files", std::move(files)}, {"restored", r.restored}, {"failed", r.failed}, {"left", r.left}};
}

nlohmann::json toJson(const EmptyReport& r) { return {{"files", r.files}, {"bytes", r.bytes}, {"kept", r.kept}}; }

}
