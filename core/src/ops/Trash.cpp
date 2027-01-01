#include "ops/Trash.hpp"

#include "audit/Trail.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/File.hpp"
#include "auth/stepup/StepUp.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/fs/Trash.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Config.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryAccess.hpp"
#include "ops/Stats.hpp"
#include "ops/VaultSettings.hpp"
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
#include "trash/Room.hpp"
#include "units/Size.hpp"
#include "vault/Content.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <tuple>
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

std::string size(const uint64_t bytes) { return units::sizeText(bytes); }
std::string filesText(const uint64_t n) { return fmt::format("{} file{}", n, n == 1 ? "" : "s"); }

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
    const auto limits = vh::trash::limitsOf(engine);
    Keep out{.seconds = k.time.count(), .setting = k.setting, .server_seconds = k.server.count(),
             .least_seconds = k.floor.count(),
             .bucket_seconds = engine.type() == vh::storage::StorageType::Cloud ? k.bySync().count() : 0, .max_bytes = limits.vault, .limit_bytes = limits.least(),
             .warning = {}, .managed_by = std::nullopt};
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
    uint64_t bucket_bytes{};                // of everything in the vault's trash
};

// What waits, can come back and the caller may see, the newest first. What nobody holds any more isn't offered; a pass ends it.
Seen visible(const EnginePtr& engine, Gate& gate) {
    Seen out;
    const bool held = vh::mirror::access::held(engine->vault->id);
    auto rows = Q::waiting(engine->vault->id);
    const auto where = vh::trash::whereabouts(*engine, rows);
    for (auto& row : rows) {
        const auto& at = where.at(row->id);
        out.bucket_bytes += at.bucket_bytes;
        if ((!held && !at.any()) || !gate.allows(row->path.generic_string(), Action::Lookup)) continue;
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
    item.content = source.here ? "here" : listing.keep.managed_by ? "managed" : source.archived.empty() ? "bucket" : "archived";
    if (!source.bucket) return;   // (in a paused one, perhaps: restoring says so)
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

// What a shorter time ends.
std::string endsNow(const Q::Usage& due) {
    if (!due.files) return "No file has been in it for longer yet.";
    return fmt::format("{} ({}) {} been in it for longer, and {} with the next sync. That can't be undone.", filesText(due.files),
                       size(due.bytes), due.files == 1 ? "has" : "have", due.files == 1 ? "goes" : "go");
}

std::string overText(const uint64_t over, const std::string& whose, const uint64_t limit) {
    return fmt::format("{} takes {} now. With a limit of {} its oldest files go with the next sync, about {} of them. That can't be "
                       "undone.", whose, size(limit + over), size(limit), size(over));
}

vh::trash::Keep keepNext(const vh::storage::Engine& engine, const vh::trash::Keep& before, const std::optional<int64_t> seconds) {
    if (seconds && (*seconds < 0 || *seconds > vh::trash::kLongest.count()))
        throw Invalid(fmt::format("a file can stay in the trash for up to {}", words(vh::trash::kLongest.count())));
    if (seconds && *seconds < before.floor.count())
        throw Invalid("The trash of a vault with a bucket keeps files for at least an hour");
    return vh::trash::keepWith(engine, seconds);
}

// What less time means for a vault's files; no text: it isn't less.
Warning keepGoes(const uint32_t vaultId, const vh::trash::Keep& before, const vh::trash::Keep& after) {
    if (after.time >= before.time) return {};
    const auto text = warningFor(after);
    const auto due = Q::olderThan(vaultId, after.time.count());
    return {.text = (text.empty() ? "Files will stay in the trash for " + words(after.time.count()) + " instead of " +
                                        words(before.time.count())
                                  : text) + ". " + endsNow(due),
            .deletes = due.files > 0};
}

vh::config::TrashConfig serverNext(const vh::config::TrashConfig& before, const ServerChange& change) {
    auto next = before;
    try {
        if (change.keep) next.keep = vh::config::parseKeepTime(*change.keep);
        if (change.max_size) next.max_size = vh::config::parseDiskShare(*change.max_size);
        if (change.low_space) next.low_space = vh::config::parseDiskShare(*change.low_space);
        vh::config::validateTrash(next);
    } catch (const std::invalid_argument& e) {
        throw Invalid(e.what());
    }
    return next;
}

// What a change of the server's trash ends; no text: nothing.
Warning serverGoes(const vh::config::TrashConfig& before, const vh::config::TrashConfig& next) {
    std::string goes;
    bool deletes = false;
    if (next.keep < before.keep) {
        Q::Usage due;
        const auto& manager = vh::runtime::Deps::get().storageManager;
        for (const auto& engine : manager ? manager->getEngines() : std::vector<std::shared_ptr<vh::storage::Engine>>{}) {
            if (!engine || !engine->vault || vh::mirror::access::held(engine->vault->id)) continue;
            if (Q::setting(engine->vault->id).keep_seconds) continue;   // a time of its own
            const auto part = Q::olderThan(engine->vault->id, vh::trash::keepWith(*engine, next.keep.count()).time.count());
            due.files += part.files;
            due.bytes += part.bytes;
        }
        goes = (next.keep.count() ? "Files will stay in the trash for " + words(next.keep.count()) + " instead of " +
                                        words(before.keep.count()) + ", in every vault without a time of its own"
                                  : std::string("There will be no trash in vaults without a time of their own: what is deleted there is "
                                                "gone at once. Those with a bucket keep it for an hour")) + ". " + endsNow(due);
        deletes = due.files > 0;
    }
    const auto disk = vh::trash::disk();
    const auto capacity = disk ? disk->capacity : 0;
    if (next.max_size != before.max_size && !next.max_size.none() && next.max_size.of(capacity))
        if (const auto over = vh::trash::overLimit(std::nullopt, next.max_size.of(capacity))) {
            goes += (goes.empty() ? "" : " ") + overText(over, "The trash of this server", next.max_size.of(capacity));
            deletes = true;
        }
    if (next.low_space.of(capacity) > before.low_space.of(capacity) && disk && disk->free < next.low_space.of(capacity)) {
        goes += fmt::format("{}This server has {} free, less than {}, so the oldest files of the trash go with the next sync until "
                            "there is as much.", goes.empty() ? "" : " ", size(disk->free), size(next.low_space.of(capacity)));
        deletes = true;
    }
    return {.text = std::move(goes), .deletes = deletes};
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

namespace trash_detail {

vault_settings::Event settingEvent(nlohmann::json details = nlohmann::json::object()) {
    return {.action = "trash.keep.set", .tag = "trash", .details = std::move(details)};
}

// A vault's own setting, with the event of a change or of its refusal.
Keep changeSetting(const Actor& actor, const uint32_t vaultId, const char* name, const std::function<Keep()>& change) {
    Keep out;
    vault_settings::refusals(actor, vaultId, [&] { return std::string(name); }, [&] { out = change(); }, settingEvent());
    return out;
}

void saveSetting(const Actor& actor, const uint32_t vaultId, const Q::Setting& setting, nlohmann::json details) {
    vault_settings::record(actor, vaultId, [&](vault_settings::Event&) { Q::setSetting(vaultId, setting, actor->id); },
                           settingEvent(std::move(details)));
}

Keep setKeepAllowed(const Actor& actor, const uint32_t vaultId, const std::optional<int64_t> seconds, const bool confirm) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (!d::may(actor, vaultId, d::ConfigPerm::Edit)) throw Denied("you do not have permission to change this vault's settings");
    vh::mirror::access::refuseIfHeld(vaultId, "trash.keep.set");
    const auto before = vh::trash::keepOf(*engine);
    const auto after = d::keepNext(*engine, before, seconds);
    if (const auto goes = d::keepGoes(vaultId, before, after).text; !goes.empty()) {
        if (!confirm) throw NeedsConfirmation(KEEP_CONFIRM, goes);
        auth::stepup::require(auth::stepup::Family::DataDestroy, "trash.keep.set:" + std::to_string(vaultId));
    }
    auto setting = d::Q::setting(vaultId);
    setting.keep_seconds = seconds;
    saveSetting(actor, vaultId, setting, {{"seconds", d::orNull(seconds)}, {"previous", d::orNull(before.setting)}});
    return d::viewOf(*engine, after);
}

}

Keep setKeep(const Actor& actor, const uint32_t vaultId, const std::optional<int64_t> seconds, const bool confirm) {
    return trash_detail::changeSetting(actor, vaultId, "trash.keep",
                                       [&] { return trash_detail::setKeepAllowed(actor, vaultId, seconds, confirm); });
}

Warning keepWarning(const Actor& actor, const uint32_t vaultId, const std::optional<int64_t> seconds) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (!d::may(actor, vaultId, d::ConfigPerm::Edit)) throw Denied("you do not have permission to change this vault's settings");
    const auto before = vh::trash::keepOf(*engine);
    return d::keepGoes(vaultId, before, d::keepNext(*engine, before, seconds));
}

namespace trash_detail {

Keep setMaxBytesAllowed(const Actor& actor, const uint32_t vaultId, const std::optional<uint64_t> bytes, const bool confirm) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (!d::may(actor, vaultId, d::ConfigPerm::Edit)) throw Denied("you do not have permission to change this vault's settings");
    vh::mirror::access::refuseIfHeld(vaultId, "trash.keep.set");
    if (bytes && (*bytes < units::kMB || *bytes > (1ULL << 53)))
        throw Invalid("a vault's trash can be limited to 1 MB or more. To have no trash, turn it off");
    auto setting = d::Q::setting(vaultId);
    if (bytes && vh::trash::overLimit(vaultId, *bytes) && (!setting.max_bytes || *bytes < *setting.max_bytes)) {
        if (!confirm)
            throw NeedsConfirmation(KEEP_CONFIRM, d::overText(vh::trash::overLimit(vaultId, *bytes), "The trash of this vault", *bytes));
        auth::stepup::require(auth::stepup::Family::DataDestroy, "trash.keep.set:" + std::to_string(vaultId));
    }
    const auto before = std::exchange(setting.max_bytes, bytes);
    saveSetting(actor, vaultId, setting, {{"max_bytes", d::orNull(bytes)}, {"previous_max_bytes", d::orNull(before)}});
    return d::keepOf(*engine);
}

}

Keep setMaxBytes(const Actor& actor, const uint32_t vaultId, const std::optional<uint64_t> bytes, const bool confirm) {
    return trash_detail::changeSetting(actor, vaultId, "trash.max_size",
                                       [&] { return trash_detail::setMaxBytesAllowed(actor, vaultId, bytes, confirm); });
}

Check check(const Actor& actor, const uint32_t vaultId, const std::vector<std::string>& paths) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    if (paths.empty()) throw Invalid("name at least one path");
    d::Gate gate(actor, engine);
    std::vector<std::string> at;
    for (const auto& p : paths) {
        at.push_back(vh::ops::recovery::access::normalize(p));
        if (!gate.allows(at.back(), d::Action::Lookup, true)) throw Denied("Permission denied: " + at.back());
    }
    Check out;
    if (vh::mirror::access::held(vaultId)) {
        out.text = "Deleted files wait in the trash of the server in charge of this vault.";
        return out;
    }
    out.seconds = vh::trash::keepOf(*engine).time.count();
    const auto largest = out.seconds ? vh::trash::largestThatFits(*engine) : std::nullopt;
    // The limit is for sealed bytes, the files' sizes are plain: near it the file on the disk says which it is.
    const auto surely = [&]() -> uint64_t {
        if (!largest) return std::numeric_limits<int64_t>::max();
        const auto more = vh::vault::content::newSealedSize(*largest) - *largest;
        return *largest - std::min<uint64_t>(*largest, more);
    }();
    const auto files = d::Q::filesAt(vaultId, at, surely);
    out.files = files.files;
    if (out.seconds == 0) {
        out.undo = false;
        out.text = "This vault has no trash, so this can’t be undone.";
        return out;
    }
    std::string name;
    out.too_large = files.larger - files.large.size();
    for (const auto id : files.large) {
        const auto file = vh::db::query::fs::File::getFileById(id);
        if (!file || vh::trash::isKeptElsewhere(*engine, *file)) continue;
        std::error_code ec;
        const auto sealed = std::filesystem::file_size(file->backing_path, ec);
        if (!largest || (!ec && sealed <= *largest)) continue;   // without a limit nothing is too large
        ++out.too_large;
        // By its name only when the caller named it: below a folder there may be what they can't see.
        name = std::ranges::contains(at, file->path.generic_string()) ? fmt::format("{} ({})", file->name, d::size(file->size_bytes))
                                                                     : std::string("The file in it");
    }
    const auto time = d::words(out.seconds);
    const auto limit = d::size(largest.value_or(0));
    const bool bucket = std::dynamic_pointer_cast<vh::storage::CloudEngine>(engine) != nullptr;
    if (out.too_large && out.too_large == out.files) {
        out.undo = false;
        out.text = out.files == 1 ? fmt::format("{} is too large for the trash ({}), so this can’t be undone.", name, limit)
                                  : fmt::format("These files are too large for the trash ({}), so this can’t be undone.", limit);
        return out;
    }
    if (out.too_large)
        out.text = fmt::format("{} of the {} files {} too large for the trash ({}) and can’t be brought back. The others can be "
                               "restored for {}.", out.too_large, out.files, out.too_large == 1 ? "is" : "are", limit, time);
    else if (largest && files.bytes > *largest && !bucket)
        out.text = fmt::format("Together these files ({}) are larger than the trash may be ({}), so only a part of them can be "
                               "restored, for {}.", d::size(files.bytes), limit, time);
    else out.text = fmt::format("Deleted files can be restored from the trash for {}.", time);
    if (const auto disk = vh::trash::disk(); disk && disk->low()) {
        out.low_space = true;
        out.text += fmt::format(" This server is low on disk space ({} free), so they may leave the trash early.", d::size(disk->free));
    }
    return out;
}

Server server(const Actor& actor) {
    namespace d = trash_detail;
    stats::requireSystem(actor, "the trash of this server");
    const auto settings = vh::config::Registry::trash();
    Server out{.keep = vh::config::keepTimeToString(settings.keep), .max_size = vh::config::diskShareToString(settings.max_size),
               .low_space = vh::config::diskShareToString(settings.low_space), .keep_seconds = settings.keep.count()};
    if (const auto disk = vh::trash::disk()) {
        out.disk = {.size_bytes = disk->capacity, .used_bytes = disk->capacity - std::min(disk->capacity, disk->free),
                    .free_bytes = disk->free, .low_below_bytes = disk->low_below, .low = disk->low(),
                    .kept_free_bytes = disk->kept_free, .full = disk->full()};
        if (const auto state = vh::trash::diskState()) out.disk->warning = vh::trash::describe(*state);
        if (settings.max_size.percent) out.limit_bytes = settings.max_size.of(disk->capacity);
    }
    if (settings.max_size.bytes) out.limit_bytes = settings.max_size.bytes;
    const auto& manager = vh::runtime::Deps::get().storageManager;
    if (!manager) return out;
    for (const auto& engine : manager->getEngines()) {
        if (!engine || !engine->vault) continue;
        const auto id = engine->vault->id;
        const auto usage = d::Q::usage(id);
        if (!usage.files) continue;
        const auto keep = vh::trash::keepOf(*engine);
        Server::Vault v{.id = id, .name = engine->vault->name, .files = usage.files, .bytes = usage.bytes,
                        .here_bytes = usage.here_bytes, .bucket_bytes = 0, .keep_seconds = keep.time.count(),
                        .own = keep.setting.has_value(), .managed = vh::mirror::access::held(id)};
        for (const auto& [_, at] : vh::trash::whereabouts(*engine, d::Q::waiting(id))) v.bucket_bytes += at.bucket_bytes;
        out.files += v.files;
        out.bytes += v.bytes;
        out.bucket_bytes += v.bucket_bytes;
        out.vaults.push_back(std::move(v));
    }
    out.here_bytes = d::Q::hereBytes(std::nullopt);   // with that of deleted vaults that can be restored: the limit counts it
    out.undecided_bytes = d::Q::undecidedBytes(std::nullopt);
    std::ranges::sort(out.vaults, [](const auto& a, const auto& b) {
        return std::tie(b.here_bytes, b.bytes, a.id) < std::tie(a.here_bytes, a.bytes, b.id);
    });
    return out;
}

Server setServer(const Actor& actor, const ServerChange& change) {
    namespace d = trash_detail;
    const auto asked = [&] {
        std::string names;
        for (const auto& [given, name] : {std::pair{change.keep.has_value(), "trash.keep"}, std::pair{change.max_size.has_value(), "trash.max_size"},
                                          std::pair{change.low_space.has_value(), "trash.low_space"}})
            if (given) names += (names.empty() ? "" : ",") + std::string(name);
        return names;
    };
    vh::ops::config::recordRefusal(actor, asked, [&] {
        requireActor(actor);
        if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
        const auto before = vh::config::Registry::trash(true);
        const auto next = d::serverNext(before, change);
        if (next == before) return;

        if (const auto goes = d::serverGoes(before, next).text; !goes.empty()) {
            if (!change.confirm) throw NeedsConfirmation(KEEP_CONFIRM, goes);
            auth::stepup::require(auth::stepup::Family::DataDestroy, "trash.server.set");
        } else auth::stepup::require(auth::stepup::Family::Settings);
        vh::ops::config::setTrash(actor, next);   // and records it
    });
    return server(actor);
}

Warning serverWarning(const Actor& actor, const ServerChange& change) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
    const auto before = vh::config::Registry::trash(true);
    return trash_detail::serverGoes(before, trash_detail::serverNext(before, change));
}

Listing list(const Actor& actor, const uint32_t vaultId, const Ask& ask) {
    namespace d = trash_detail;
    const auto engine = d::engineFor(actor, vaultId);
    d::Gate gate(actor, engine);
    const auto under = ask.under ? std::make_optional(vh::ops::recovery::access::normalize(*ask.under)) : std::nullopt;
    if (!gate.allows(under.value_or("/"), d::Action::Lookup, true)) throw Denied("Permission denied: " + under.value_or("/"));

    Listing out{.keep = d::keepOf(*engine)};
    const auto bySync = vh::trash::keepOf(*engine).bySync().count();
    out.here_bytes = d::Q::usage(vaultId).here_bytes;
    out.undecided_bytes = d::Q::undecidedBytes(vaultId);
    const auto undecided = d::Q::undecided(vaultId), inSyncWindow = d::Q::inSyncWindow(vaultId);
    const auto now = std::time(nullptr);
    const auto limit = std::clamp<std::size_t>(ask.limit, 1, kPage);
    std::vector<d::Q::Row> page;
    const auto seen = d::visible(engine, gate);
    out.bucket_bytes = seen.bucket_bytes;
    for (const auto& row : seen.rows) {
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
                  .seconds_left = std::nullopt, .undecided = undecided.contains(row->id), .name_in_use = gate.exists(row->path.generic_string()), .earlier_content = row->content_of.has_value(),
                  .file = {}, .content = {}, .bucket = {}, .cost = {}, .conditions = {}};
        if (const auto it = names.find(static_cast<uint32_t>(row->trashed_by)); it != names.end() && row->cause != "sync") item.trashed_by = it->second;
        else if (row->cause != "sync") item.trashed_by = row->trashed_by_name;
        if (!out.keep.managed_by && !item.undecided)
            item.seconds_left = std::max<int64_t>(0, (inSyncWindow.contains(row->id) ? bySync : out.keep.seconds) - std::max<int64_t>(0, now - row->held_since));
        if (const auto file = vh::trash::fileOf(*row); file && gate.allows(file->path.generic_string(), d::Action::Lookup))
            item.file = file->path.generic_string();
        d::describeSource(item, *engine, *row, out);
        out.items.push_back(std::move(item));
    }
    return out;
}

vh::trash::Restored restoreOne(const Actor& actor, const std::shared_ptr<vh::storage::Engine>& engine, recovery::access::Gate& gate,
                               const vh::fs::model::file::Trashed& row, const std::shared_ptr<vh::fs::model::File>& into) {
    using trash_detail::Action;
    const auto path = row.path.generic_string();
    if (into) {
        const auto at = into->path.generic_string();
        if (!gate.allows(at, Action::Lookup) || !gate.allows(at, Action::Overwrite))
            throw Denied("you may not replace what " + path + " holds now");
    } else if (!gate.allows(path, Action::Write)) throw Denied("you may not create " + path);
    for (auto folder = row.path.parent_path(); !into && folder != "/" && !folder.empty() && !gate.exists(folder.generic_string());
         folder = folder.parent_path())
        if (!gate.allows(folder.generic_string(), Action::Touch, true))
            throw Denied("you may not create the folder " + folder.generic_string());
    auto back = into ? vh::trash::putBack(engine, row, *into, actor) : vh::trash::restore(engine, row, actor);
    vh::audit::record({.action = "trash.restore", .actor_id = actor->id, .actor = actor->name(), .vault_id = engine->vault->id,
                       .entry_id = back.id, .details = {{"trash_id", row.id}, {"renamed", back.renamed}, {"in_place", back.in_place}}},
                      fmt::format("[trash] {} restored trash entry {} of vault {} as entry {}", actor->name(), row.id,
                                  engine->vault->id, back.id));
    return back;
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
            const auto back = restoreOne(actor, engine, gate, *row, inPlace ? vh::trash::fileOf(*row) : nullptr);
            one.restored_to = back.path.generic_string();
            one.in_place = back.in_place;
            if (!back.archived.empty()) one.archived = back.archived;
            ++out.restored;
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
        const auto undecided = d::Q::undecided(vaultId);
        out.undecided = std::erase_if(rows, [&](const d::Q::Row& r) { return undecided.contains(r->id); });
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
                                                                units::sizeText(total))) +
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
            {"least_seconds", k.least_seconds}, {"bucket_seconds", k.bucket_seconds}, {"max_bytes", d::orNull(k.max_bytes)}, {"limit_bytes", d::orNull(k.limit_bytes)},
            {"warning", k.warning.empty() ? nlohmann::json(nullptr) : nlohmann::json(k.warning)},
            {"managed_by", d::orNull(k.managed_by)}};
}

nlohmann::json toJson(const Check& c) {
    return {{"undo", c.undo}, {"files", c.files}, {"too_large", c.too_large}, {"low_space", c.low_space}, {"text", c.text},
            {"seconds", c.seconds}};
}

nlohmann::json toJson(const Server& s) {
    namespace d = trash_detail;
    auto vaults = nlohmann::json::array();
    for (const auto& v : s.vaults)
        vaults.push_back({{"vault_id", v.id}, {"name", v.name}, {"files", v.files}, {"bytes", v.bytes}, {"here_bytes", v.here_bytes},
                          {"bucket_bytes", v.bucket_bytes}, {"keep_seconds", v.keep_seconds}, {"own_time", v.own},
                          {"managed", v.managed}});
    return {{"keep", s.keep}, {"keep_seconds", s.keep_seconds}, {"max_size", s.max_size}, {"low_space", s.low_space},
            {"limit_bytes", d::orNull(s.limit_bytes)},
            {"disk", s.disk ? nlohmann::json{{"size_bytes", s.disk->size_bytes}, {"used_bytes", s.disk->used_bytes},
                                             {"free_bytes", s.disk->free_bytes}, {"low_below_bytes", s.disk->low_below_bytes},
                                             {"kept_free_bytes", s.disk->kept_free_bytes}, {"full", s.disk->full},
                                             {"warning", s.disk->warning},
                                             {"low", s.disk->low}}
                            : nlohmann::json(nullptr)},
            {"files", s.files}, {"bytes", s.bytes}, {"here_bytes", s.here_bytes}, {"undecided_bytes", s.undecided_bytes}, {"bucket_bytes", s.bucket_bytes},
            {"vaults", std::move(vaults)}};
}

nlohmann::json toJson(const Listing& l) {
    namespace d = trash_detail;
    auto items = nlohmann::json::array();
    for (const auto& i : l.items)
        items.push_back({{"id", i.id}, {"path", i.path}, {"name", i.name}, {"size_bytes", i.size_bytes},
                         {"trashed_at", vh::db::encoding::timestampToString(i.trashed_at)}, {"trashed_by", d::orNull(i.trashed_by)},
                         {"cause", i.cause}, {"seconds_left", d::orNull(i.seconds_left)}, {"undecided", i.undecided}, {"name_in_use", i.name_in_use},
                         {"earlier_content", i.earlier_content}, {"file", d::orNull(i.file)}, {"content", i.content}, {"bucket", d::orNull(i.bucket)}, {"cost", d::orNull(i.cost)},
                         {"conditions", i.conditions}});
    return {{"keep", toJson(l.keep)}, {"files", l.files}, {"bytes", l.bytes}, {"here_bytes", l.here_bytes},
            {"undecided_bytes", l.undecided_bytes}, {"bucket_bytes", l.bucket_bytes},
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

nlohmann::json toJson(const EmptyReport& r) { return {{"files", r.files}, {"bytes", r.bytes}, {"kept", r.kept}, {"undecided", r.undecided}}; }

}
