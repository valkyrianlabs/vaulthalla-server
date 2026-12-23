#include "ops/FsLocal.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/permission/vault/sync/Action.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <utility>

namespace vh::ops::fs::local {

namespace fs_local_detail {

namespace archive = vh::storage::s3::archive;
namespace pricing = vh::storage::s3::pricing;
namespace space = vh::vault::local_space;
using vh::fs::model::File;
using FilePtr = std::shared_ptr<File>;
using Action = vh::rbac::permission::vault::FilesystemAction;
using SyncPerm = vh::rbac::permission::vault::sync::SyncActionPermissions;
using VaultPerm = vh::rbac::permission::admin::VaultPermissions;
using Settings = vh::db::query::fs::LocalSpace;
using Elsewhere = vh::storage::CloudEngine::Elsewhere;

struct Target {
    std::shared_ptr<vh::storage::Engine> any;
    std::shared_ptr<vh::storage::CloudEngine> engine;   // null: the vault has no bucket
    std::shared_ptr<vh::fs::model::Entry> entry;
    std::optional<std::string> everything_stays;        // why nothing can be freed or kept
};

Target target(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    requireActor(actor);
    const auto& deps = vh::runtime::Deps::get();
    Target t{.any = deps.storageManager ? deps.storageManager->getEngine(vaultId) : nullptr, .engine = nullptr,
             .entry = nullptr, .everything_stays = {}};
    if (!t.any || !t.any->vault) throw NotFound("no storage engine for vault " + std::to_string(vaultId));
    switch (check(actor, vaultId, path, Action::Lookup)) {
    case Access::Allowed: break;
    case Access::Denied: throw Denied("Permission denied: " + path.string());
    case Access::Missing: throw NotFound("no such entry: " + path.string());
    }
    t.entry = deps.fsCache->getEntry(t.any->vaultPathToFusePath(path));
    if (!t.entry) throw NotFound("no such entry: " + path.string());
    if (t.entry->isSymlink()) throw Invalid("a link takes no room on this server's disk: " + path.string());
    t.engine = std::dynamic_pointer_cast<vh::storage::CloudEngine>(t.any);
    if (t.engine && t.engine->remotes().empty()) t.engine = nullptr;
    using vh::sync::model::RemotePolicy;
    const auto policy = std::dynamic_pointer_cast<RemotePolicy>(vh::db::query::sync::Policy::getSync(vaultId));
    if (!t.engine) t.everything_stays = "This vault has no bucket: all of its files are on this server's disk";
    else if (!policy || policy->strategy != RemotePolicy::Strategy::Cache)
        t.everything_stays = "This vault's sync strategy is " +
                             (policy ? vh::sync::model::to_string(policy->strategy) : std::string("not known")) +
                             ": its files stay on this server's disk anyway. Keeping and freeing are for the strategy cache";
    return t;
}

// As ops::vaults::update, which changes the vault's limit.
void requireEdit(const Actor& actor, const uint32_t vaultId, const char* what) {
    vh::mirror::access::refuseIfHeld(vaultId, what);
    if (!vh::rbac::resolver::Admin::has<VaultPerm>({.user = actor, .permission = VaultPerm::Edit, .vault_id = vaultId}))
        throw Denied("you do not have permission to edit this vault");
}

bool mayFetch(const Actor& actor, const uint32_t vaultId) {
    return vh::rbac::resolver::Vault::has<SyncPerm>({.user = actor, .permission = SyncPerm::Trigger, .vault_id = vaultId});
}

std::vector<FilePtr> filesAt(const Target& t, const std::filesystem::path& path) {
    const auto id = t.any->vault->id;
    std::vector<FilePtr> files;
    if (t.entry->isDirectory()) files = vh::db::query::fs::File::listFilesInDir(id, path, true);
    else files.push_back(vh::db::query::fs::File::getFileByPath(id, path));
    std::erase_if(files, [](const FilePtr& f) {
        return !f || f->size_bytes == 0 || vh::fs::isUploadStagingName(f->name);
    });
    return files;
}

bool isHere(const vh::storage::Engine& engine, const FilePtr& f) {
    if (const auto* cloud = dynamic_cast<const vh::storage::CloudEngine*>(&engine)) return cloud->onDisk(f);
    std::error_code ec;
    return std::filesystem::is_regular_file(f->backing_path, ec);
}

// Path rules may hide a file below a folder the caller sees.
struct Names {
    vh::rbac::fs::tree::Judge judge;
    Names(const Actor& actor, const uint32_t vaultId) : judge(vh::rbac::fs::cache_tree::forAccount(actor, vaultId)) {}
    [[nodiscard]] std::string of(const std::filesystem::path& file) const {
        const auto name = vh::rbac::fs::cache_tree::pathOf(file);
        return judge.allows(Action::Lookup, name, true, false) ? name : std::string("a file you can't see");
    }
    void add(std::vector<std::string>& to, const std::filesystem::path& file) const {
        if (to.size() < kFilesNamed) to.push_back(of(file));
    }
};

KeepView viewOf(const Actor& actor, const Target& t, const std::filesystem::path& path) {
    namespace rules = vh::rbac::fs::cache_tree;
    KeepView view{.path = path, .folder = t.entry->isDirectory(), .everything_stays = t.everything_stays};
    const space::Pins pins(t.any->vault->id);
    if (const auto setting = pins.at(path)) {
        view.kept = setting->keep;
        view.from = setting->from;
    }
    if (view.folder) {
        const auto judge = rules::forAccount(actor, t.any->vault->id);
        const auto top = rules::pathOf(path);
        for (const auto& pin : pins.all())
            if (const auto name = rules::pathOf(pin.path);
                name != top && name.starts_with(top == "/" ? top : top + "/") && judge.allows(Action::Lookup, name, true, true))
                view.below.push_back({.path = name, .keep = pin.keep});
    }
    for (const auto& f : filesAt(t, path)) {
        view.files.add(space::sealedSize(*f));
        if (isHere(*t.any, f)) view.on_disk.add(space::sealedSize(*f));
        if (!view.folder && t.engine) view.copies = copiesOf(*t.engine, *f);
    }
    return view;
}

void auditSetting(const Actor& actor, const Target& t, const char* action, const std::optional<bool> before,
                  const std::optional<bool> after) {
    const auto text = [](const std::optional<bool> v) { return std::string(!v ? "none" : *v ? "keep" : "let go"); };
    vh::audit::record({.action = action, .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = t.any->vault->id, .entry_id = t.entry->id,
                       .details = {{"setting", text(after)}, {"previous", text(before)}}},
                      fmt::format("[fs] {} changed what stays on disk of entry {} in vault {}: {} -> {}", actor->name(),
                                  t.entry->id, t.any->vault->id, text(before), text(after)));
}

std::optional<bool> settingOf(const Target& t) {
    for (const auto& pin : Settings::pins(t.any->vault->id))
        if (pin.entry_id == t.entry->id) return pin.keep;
    return std::nullopt;
}

// What downloading from one bucket costs by the price catalogue.
std::optional<std::string> downloadCost(const vh::storage::Remote& remote, const Count& part, std::string& currency,
                                        std::optional<std::string>& unpriced) {
    vh::sync::model::S3CostEstimate planned;
    planned.get_requests = part.files;
    planned.planned_body_download_bytes = part.bytes;
    const auto price = pricing::estimatePlannedS3Sync(remote, planned, {.mode = pricing::PriceEstimateMode::BudgetConservative});
    if (!price.available) {
        if (!unpriced) unpriced = price.unavailable_reason;
        return std::nullopt;
    }
    currency = price.currency;
    return price.estimated_cost;
}

const char* wordFor(const archive::State state) {
    switch (state) {
    case archive::State::Readable: return "readable";
    case archive::State::Archived: return "archived";
    case archive::State::Restoring: return "restoring";
    case archive::State::Restored: return "restored";
    }
    return "archived";
}

nlohmann::json countJson(const Count& c) { return {{"files", c.files}, {"bytes", c.bytes}}; }
template <class T>
nlohmann::json orNull(const std::optional<T>& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); }

nlohmann::json copiesJson(const std::vector<BucketCopy>& copies) {
    auto out = nlohmann::json::array();
    for (const auto& c : copies)
        out.push_back({{"id", c.remote_id}, {"name", c.name}, {"state", c.state}, {"verified", c.verified},
                       {"archive", c.archive.empty() ? nlohmann::json(nullptr) : nlohmann::json(c.archive)}});
    return out;
}

}

std::vector<BucketCopy> copiesOf(const storage::CloudEngine& engine, const vh::fs::model::File& f) {
    namespace d = fs_local_detail;
    const bool named = !engine.opaqueLayout() || f.object_uid;
    const bool here = engine.onDisk(std::make_shared<d::File>(f));
    std::vector<BucketCopy> out;
    for (const auto& remote : engine.remotes()) {
        BucketCopy copy{.remote_id = remote->ref().id, .name = remote->row().name};
        const auto row = named ? vh::db::query::sync::RemoteObjectIndex::getFile(remote->ref(), engine.objectKeyOf(f)) : nullptr;
        if (!row) {
            copy.state = here || engine.remotes().size() > 1 ? "pending" : "missing";
        } else {
            const auto base = vh::db::query::sync::Conflict::baseline(remote->ref(), f.id);
            const bool current = engine.opaqueLayout()
                                     ? vh::sync::model::holdsGeneration(f, *row, base ? &*base : nullptr)
                                     : vh::sync::model::classify(f, *row, base ? &*base : nullptr) ==
                                           vh::sync::model::Divergence::InSync;
            copy.state = current ? "current" : "behind";
            copy.verified = current && row->remote_verified;
            copy.archive = d::wordFor(d::archive::fromIndex(row->remote_storage_class, row->remote_restore_status).state);
        }
        out.push_back(std::move(copy));
    }
    // Pending means that it will be sent: from this disk, or from a bucket that has it.
    if (!here && std::ranges::none_of(out, [](const BucketCopy& c) { return c.state == "current"; }))
        for (auto& c : out)
            if (c.state == "pending") c.state = "missing";
    return out;
}

KeepView show(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    return fs_local_detail::viewOf(actor, fs_local_detail::target(actor, vaultId, path), path);
}

KeepReport set(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep,
               const bool send, const unsigned int seconds) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.keep");
    if (t.everything_stays) throw Invalid(*t.everything_stays);
    const auto& engine = *t.engine;

    KeepReport report;
    report.free_space = engine.freeSpace();
    std::vector<d::FilePtr> missing;
    const d::Names names(actor, vaultId);
    if (keep) {
        // What a folder below lets go stays let go.
        const d::space::Pins pins(vaultId);
        const auto top = vh::rbac::fs::cache_tree::pathOf(path);
        const auto letGo = [&](const d::File& f) {
            const auto setting = pins.at(f.path);
            if (!setting || setting->keep) return false;
            const auto from = setting->from.string();
            return from != top && from.starts_with(top == "/" ? top : top + "/");
        };
        const auto indexed = vault::remotes::indexReadOnce();
        std::map<const vh::storage::Remote*, Count> from;
        for (const auto& f : d::filesAt(t, path)) {
            if (engine.onDisk(f) || letGo(*f)) continue;
            const auto size = d::space::sealedSize(*f);
            const auto [where, remote] = engine.elsewhere(*f, nullptr, indexed, false);
            if (where == d::Elsewhere::Readable) {
                report.wanted.add(size);
                from[remote].add(size);
                missing.push_back(f);
            } else if (where == d::Elsewhere::Archived) {
                report.archived.add(size);
                names.add(report.archived_files, f->path);
            } else {
                report.unavailable.add(size);
            }
        }
        for (const auto& [remote, part] : from)
            report.sources.push_back({.bucket = remote->row().name, .part = part,
                                      .cost = d::downloadCost(*remote, part, report.currency, report.unpriced)});
        if (report.wanted.bytes > report.free_space)
            throw Refused("fetch_no_space", fmt::format(
                "{} file(s), {}, would have to be downloaded to keep {} on this server, and the vault may only store {} more "
                "here. Nothing was changed", report.wanted.files, vh::fs::ops::bytesToSize(report.wanted.bytes), path.string(),
                vh::fs::ops::bytesToSize(report.free_space)));
        if (!missing.empty() && send && !d::mayFetch(actor, vaultId))
            throw Denied("Permission denied: downloading the missing files spends money on the vault's bucket and needs the "
                         "vault's sync trigger permission");
    }
    if (missing.empty() || send) {
        const auto before = d::settingOf(t);
        if (!d::Settings::setPin(vaultId, t.entry->id, keep)) throw NotFound("no such entry: " + path.string());
        d::auditSetting(actor, t, "fs.keep.set", before, keep);
        report.set = true;
    }
    if (report.set && !missing.empty()) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        std::size_t next = 0;
        for (; next < missing.size() && !report.stopped; ++next) {
            const auto& f = missing[next];
            if (next && std::chrono::steady_clock::now() >= deadline) {
                report.stopped = "the time for one run is up";
                break;
            }
            try {
                (void)engine.hydrate(f);
                report.fetched.add(d::space::sealedSize(*f));
            } catch (const std::exception& e) {
                ++report.failed;
                if (report.failures.size() < kFilesNamed) report.failures.push_back(names.of(f->path) + ": " + e.what());
                if (std::string_view(e.what()).starts_with("fetch_no_space")) report.stopped = "the disk is full";
            }
        }
        for (; next < missing.size(); ++next) report.left.add(d::space::sealedSize(*missing[next]));
    }
    report.view = d::viewOf(actor, t, path);
    return report;
}

KeepView clear(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.keep");
    if (const auto before = d::settingOf(t)) {
        d::Settings::clearPin(t.entry->id);
        d::auditSetting(actor, t, "fs.keep.clear", before, std::nullopt);
    }
    return d::viewOf(actor, t, path);
}

FreeReport free(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask) {
    namespace d = fs_local_detail;
    using vh::storage::s3::provider::tierConditions;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.free");
    if (t.everything_stays) throw Invalid(*t.everything_stays);
    if (ask.send && ask.archived_ok && ask.confirm != t.any->vault->name)
        throw NeedsConfirmation("archived_only", "Files whose only other copies are archived can't be opened until a restore "
                                                 "has finished, which takes hours and is billed. Confirm it with the vault's "
                                                 "name (--archived-ok --confirm " + t.any->vault->name + ")");

    d::space::Decider decider(t.engine, {.archived_ok = ask.archived_ok, .read_back = d::mayFetch(actor, vaultId)});
    const d::space::Decider strict(t.engine);
    const auto whole = decider.vault();
    const d::Names names(actor, vaultId);
    FreeReport report;
    const auto stays = [&](const d::FilePtr& f, const d::space::Stay& stay) {
        auto it = std::ranges::find(report.stays, stay, &FreeReport::Group::stay);
        if (it == report.stays.end()) it = report.stays.insert(report.stays.end(), {.stay = stay});
        it->count.add(d::space::sealedSize(*f));
        names.add(it->files, f->path);
    };

    std::vector<d::FilePtr> candidates;
    std::map<const vh::storage::Remote*, Count> readBack;
    std::set<std::string> classes;
    for (const auto& f : d::filesAt(t, path)) {
        const auto size = d::space::sealedSize(*f);
        report.files.add(size);
        if (!t.engine->onDisk(f)) continue;
        report.here.add(size);
        if (const auto stay = whole ? whole : decider.file(*f)) {
            stays(f, *stay);
            continue;
        }
        candidates.push_back(f);
        report.goes.add(size);
        const auto unproven = decider.unproven(*f);
        if (!unproven.empty()) report.read_back.add(size);
        for (const auto* remote : unproven) readBack[remote].add(size);
        if (ask.archived_ok && strict.file(*f) == d::space::Stay{d::space::Why::Archived}) {
            report.archived_only.add(size);
            for (const auto& copy : t.engine->currentCopies(*f))
                for (const auto& tier : copy.remote->providerProfile() ? copy.remote->providerProfile()->storageTiers()
                                                                       : std::vector<vh::storage::s3::provider::StorageTier>{})
                    if (tier.wire_class == copy.archive.storage_class && classes.insert(copy.archive.storage_class).second)
                        for (const auto& line : tierConditions(tier)) report.archived_conditions.push_back(line);
        }
    }
    std::optional<std::string> unpriced;
    double cost = 0;
    for (const auto& [remote, part] : readBack)
        if (const auto one = d::downloadCost(*remote, part, report.currency, unpriced)) cost += std::strtod(one->c_str(), nullptr);
    if (!readBack.empty() && !unpriced) report.read_back_cost = fmt::format("{:.2f}", cost);
    if (!ask.send) return report;

    if (candidates.empty()) {
        if (!t.entry->isDirectory() && !report.stays.empty())
            throw Refused("not_releasable", path.string() + " stays on this server: " + d::space::text(report.stays.front().stay));
        return report;
    }
    const auto run = d::space::freeAll(*t.engine, decider, candidates, std::nullopt, ask.seconds, "fs.free", path.string());
    report.freed = run.freed;
    report.stopped = run.stopped;
    report.left = candidates.size() - run.looked_at;
    for (const auto& [f, stay] : run.stayed) stays(f, stay);
    vh::audit::record({.action = "fs.free",
                       .outcome = report.freed.files ? vh::audit::Outcome::Success : vh::audit::Outcome::Failure,
                       .actor_id = actor->id, .actor = actor->name(), .vault_id = vaultId, .entry_id = t.entry->id,
                       .details = {{"freed", report.freed.files}, {"bytes", report.freed.bytes},
                                   {"stayed", run.stayed.size()}, {"left", report.left}, {"archived_ok", ask.archived_ok}}},
                      fmt::format("[fs] {} freed {} file(s) ({} bytes) below entry {} of vault {} from this server's disk{}",
                                  actor->name(), report.freed.files, report.freed.bytes, t.entry->id, vaultId,
                                  ask.archived_ok ? ", archived copies accepted" : ""));
    if (!t.entry->isDirectory() && !run.stayed.empty())
        throw Refused("not_releasable", path.string() + " stays on this server: " + d::space::text(run.stayed.front().second));
    return report;
}

// ---- wire ------------------------------------------------------------------------------------------------------------------

nlohmann::json toJson(const KeepView& v) {
    namespace d = fs_local_detail;
    auto below = nlohmann::json::array();
    for (const auto& b : v.below) below.push_back({{"path", b.path.string()}, {"keep", b.keep}});
    return {{"path", v.path.string()},
            {"folder", v.folder},
            {"kept", v.kept},
            {"from", v.from ? nlohmann::json(v.from->string()) : nlohmann::json(nullptr)},
            {"below", std::move(below)},
            {"files", d::countJson(v.files)},
            {"on_disk", d::countJson(v.on_disk)},
            {"remotes", d::copiesJson(v.copies)},
            {"everything_stays", d::orNull(v.everything_stays)}};
}

nlohmann::json toJson(const KeepReport& r) {
    namespace d = fs_local_detail;
    auto sources = nlohmann::json::array();
    for (const auto& s : r.sources)
        sources.push_back({{"name", s.bucket}, {"files", s.part.files}, {"bytes", s.part.bytes}, {"cost", d::orNull(s.cost)}});
    return {{"view", toJson(r.view)},
            {"set", r.set},
            {"to_fetch", d::countJson(r.wanted)},
            {"sources", std::move(sources)},
            {"currency", r.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(r.currency)},
            {"unpriced", d::orNull(r.unpriced)},
            {"free_space", r.free_space},
            {"archived", d::countJson(r.archived)},
            {"archived_files", r.archived_files},
            {"unavailable", d::countJson(r.unavailable)},
            {"fetched", d::countJson(r.fetched)},
            {"failed", r.failed},
            {"failures", r.failures},
            {"stopped", d::orNull(r.stopped)},
            {"left", d::countJson(r.left)}};
}

nlohmann::json toJson(const FreeReport& r) {
    namespace d = fs_local_detail;
    auto stays = nlohmann::json::array();
    for (const auto& g : r.stays)
        stays.push_back({{"reason", std::string(d::space::code(g.stay.why))},
                         {"text", d::space::text(g.stay)},
                         {"remote", g.stay.bucket.empty() ? nlohmann::json(nullptr) : nlohmann::json(g.stay.bucket)},
                         {"files", g.count.files},
                         {"bytes", g.count.bytes},
                         {"paths", g.files}});
    return {{"files", d::countJson(r.files)},
            {"on_disk", d::countJson(r.here)},
            {"goes", d::countJson(r.goes)},
            {"stays", std::move(stays)},
            {"read_back", d::countJson(r.read_back)},
            {"read_back_cost", d::orNull(r.read_back_cost)},
            {"currency", r.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(r.currency)},
            {"archived_only", d::countJson(r.archived_only)},
            {"archived_conditions", r.archived_conditions},
            {"freed", d::countJson(r.freed)},
            {"stopped", d::orNull(r.stopped)},
            {"left", r.left}};
}

// ---- listings -----------------------------------------------------------------------------------------------------------------

Listing::Listing(const uint32_t vaultId) {
    const auto& manager = vh::runtime::Deps::get().storageManager;
    engine_ = std::dynamic_pointer_cast<vh::storage::CloudEngine>(manager ? manager->getEngine(vaultId) : nullptr);
    if (engine_ && engine_->remotes().empty()) engine_ = nullptr;
    if (engine_) pins_.emplace(vaultId);
}

std::string Listing::word(const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isDirectory() || of.isSymlink() || of.size_bytes == 0) return {};
    if (!engine_->onDisk(std::make_shared<vh::fs::model::File>(static_cast<const vh::fs::model::File&>(of)))) return "no";
    return pins_->keeps(of.path) ? "kept" : "yes";
}

void Listing::annotate(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isSymlink()) return;
    entry["kept"] = pins_->keeps(of.path);
    if (!of.isDirectory()) entry["on_disk"] = of.size_bytes == 0 || word(of) != "no";
}

void Listing::describe(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    annotate(entry, of);
    if (engine_ && !of.isDirectory() && !of.isSymlink())
        entry["remotes"] = fs_local_detail::copiesJson(copiesOf(*engine_, static_cast<const vh::fs::model::File&>(of)));
}

}
