#include "ops/FsLocal.hpp"

#include "audit/Trail.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/query/fs/DirectoryTier.hpp"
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
#include "ops/FsLocalCost.hpp"
#include "ops/FsLocalJobs.hpp"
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
#include "storage/s3/curl/Http.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
#include "vault/LocalSpaceMover.hpp"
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
namespace space = vh::vault::local_space;
using vh::fs::model::File;
using FilePtr = std::shared_ptr<File>;
using Action = vh::rbac::permission::vault::FilesystemAction;
using SyncPerm = vh::rbac::permission::vault::sync::SyncActionPermissions;
using VaultPerm = vh::rbac::permission::admin::VaultPermissions;
using Settings = vh::db::query::fs::LocalSpace;
using Setting = Settings::Setting;
using Elsewhere = vh::storage::CloudEngine::Elsewhere;

struct Target {
    std::shared_ptr<vh::storage::Engine> any;
    std::shared_ptr<vh::storage::CloudEngine> engine;   // null: the vault has no bucket
    std::shared_ptr<vh::fs::model::Entry> entry;
    std::optional<std::string> everything_stays;        // why nothing can be kept or let go
    space::Keeps keeps{space::Keeps::Everything};
    [[nodiscard]] bool hybrid() const { return keeps == space::Keeps::ByEntry; }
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
    auto behaviour = space::behaviourOf(vaultId, t.engine.get());
    t.keeps = behaviour.keeps;
    if (t.keeps == space::Keeps::Everything) t.everything_stays = std::move(behaviour.why);
    else if (t.hybrid()) t.everything_stays = "This vault's sync strategy is hybrid: each of its top-level files and folders is "
                                              "stored on disk or in the cloud as a whole (vh fs store)";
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

// Path rules may hide a file below a folder the caller sees. Reports carry every name until somebody reads them.
struct Names {
    static constexpr std::string_view kHidden = "a file you can't see";
    vh::rbac::fs::tree::Judge judge;
    Names(const Actor& actor, const uint32_t vaultId) : judge(vh::rbac::fs::cache_tree::forAccount(actor, vaultId)) {}
    [[nodiscard]] bool sees(const std::filesystem::path& path, const bool folder) const {
        return judge.allows(Action::Lookup, vh::rbac::fs::cache_tree::pathOf(path), true, folder);
    }
    [[nodiscard]] KeepView in(KeepView view) const {
        std::erase_if(view.below, [&](const KeepView::Below& b) { return !sees(b.path, true); });
        for (auto& group : view.stays) hide(group.files);
        hide(view.lost_files);
        return view;
    }
    [[nodiscard]] CloudReport in(CloudReport report) const {
        report.view = in(std::move(report.view));
        for (auto& group : report.stays) hide(group.files);
        return report;
    }
    [[nodiscard]] KeepReport in(KeepReport report) const {
        report.view = in(std::move(report.view));
        hide(report.archived_files);
        for (auto& [path, error] : report.failures) {
            if (sees(path, false)) continue;
            for (std::size_t at = 0; (at = error.find(path, at)) != std::string::npos; at += kHidden.size())
                error.replace(at, path.size(), kHidden);
            path = kHidden;
        }
        return report;
    }
    [[nodiscard]] FreeReport in(FreeReport report) const {
        for (auto& group : report.stays) hide(group.files);
        return report;
    }
    [[nodiscard]] Job in(Job job) const {
        if (job.keep) job.keep = in(std::move(*job.keep));
        if (job.free) job.free = in(std::move(*job.free));
        return job;
    }

private:
    void hide(std::vector<std::string>& files) const {
        for (auto& file : files)
            if (!sees(file, false)) file = kHidden;
    }
};
void name(std::vector<std::string>& to, const std::filesystem::path& file) {
    if (to.size() < kFilesNamed) to.push_back(vh::rbac::fs::cache_tree::pathOf(file));
}

void addStay(std::vector<StayGroup>& to, const File& f, const space::Stay& stay) {
    auto it = std::ranges::find(to, stay, &StayGroup::stay);
    if (it == to.end()) it = to.insert(to.end(), {.stay = stay});
    it->count.add(space::sealedSize(f));
    name(it->files, f.path);
}

// `path` lies under `top`, and isn't it.
bool isBelow(const std::filesystem::path& path, const std::filesystem::path& top) {
    namespace rules = vh::rbac::fs::cache_tree;
    const auto at = rules::pathOf(path), above = rules::pathOf(top);
    return at != above && at.starts_with(above == "/" ? above : above + "/");
}

KeepView viewOf(const Target& t, const std::filesystem::path& path) {
    namespace rules = vh::rbac::fs::cache_tree;
    KeepView view{.path = path, .folder = t.entry->isDirectory(), .everything_stays = t.everything_stays};
    const space::Pins pins(t.any->vault->id);
    if (t.hybrid()) {
        view.cloud = pins.inCloud(path);
        if (const auto found = pins.at(path)) view.archived_ok = found->archived_ok;
    } else {
        if (const auto found = pins.at(path)) {
            view.kept = found->setting == Setting::Keep;
            view.from = found->from;
        }
        if (view.folder)
            for (const auto& pin : pins.all())
                if (isBelow(pin.path, path))
                    view.below.push_back({.path = rules::pathOf(pin.path), .keep = pin.setting == Setting::Keep});
    }

    std::optional<space::Decider> decider;
    std::optional<space::Stay> whole;
    if (t.hybrid() && pins.anyCloud()) {
        decider.emplace(t.engine, space::Choices{.automatic = true});
        whole = decider->vault();
    }
    for (const auto& f : filesAt(t, path)) {
        const auto size = space::sealedSize(*f);
        view.files.add(size);
        if (isHere(*t.any, f)) {
            view.on_disk.add(size);
            if (decider && pins.inCloud(f->path)) {
                view.leaving.add(size);
                if (const auto stay = whole ? whole : decider->file(*f)) addStay(view.stays, *f, *stay);
            }
        }
        if (!view.folder && t.engine) view.copies = copiesOf(*t.engine, *f);
    }
    if (t.engine)
        for (const auto& lost : Settings::lost(t.any->vault->id)) {
            if (rules::pathOf(lost.path) != rules::pathOf(path) && !isBelow(lost.path, path)) continue;
            view.lost.add(lost.size_bytes);
            name(view.lost_files, lost.path);
        }
    return view;
}

void auditSetting(const Actor& actor, const Target& t, const char* action, const std::optional<Setting> before,
                  const std::optional<Setting> after) {
    const auto text = [](const std::optional<Setting> v) {
        return std::string(!v ? "none" : *v == Setting::Keep ? "keep" : *v == Setting::Cloud ? "cloud" : "let go");
    };
    vh::audit::record({.action = action, .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = t.any->vault->id, .entry_id = t.entry->id,
                       .details = {{"setting", text(after)}, {"previous", text(before)}}},
                      fmt::format("[fs] {} changed what stays on disk of entry {} in vault {}: {} -> {}", actor->name(),
                                  t.entry->id, t.any->vault->id, text(before), text(after)));
}

void auditStore(const Actor& actor, const Target& t, const bool before, const bool cloud, const bool archivedOk) {
    const auto text = [](const bool c) { return c ? "cloud" : "disk"; };
    vh::audit::record({.action = "fs.store.set", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = t.any->vault->id, .entry_id = t.entry->id,
                       .details = {{"where", text(cloud)}, {"previous", text(before)}, {"archived_ok", archivedOk}}},
                      fmt::format("[fs] {} changed where entry {} of vault {} is stored: {} -> {}{}", actor->name(), t.entry->id,
                                  t.any->vault->id, text(before), text(cloud), archivedOk ? ", archived copies accepted" : ""));
}

// Storage is chosen for a hybrid vault's top-level entries, and at "/" for those to come.
void requireTopLevel(const Target& t, const std::filesystem::path& path) {
    if (!t.hybrid())
        throw Invalid((t.everything_stays ? *t.everything_stays : std::string("This vault's sync strategy is cache")) +
                      ". Storing files on disk or in the cloud by folder is for the strategy hybrid (vh vault sync hybrid)");
    const auto top = space::topOf(path);
    if (vh::rbac::fs::cache_tree::pathOf(path) != top.string())
        throw Invalid(path.string() + " is stored as " + top.string() + " is: that is chosen for a top-level file or folder as a "
                      "whole (vh fs store " + std::to_string(t.any->vault->id) + " " + top.string() + ")");
}
bool isRoot(const std::filesystem::path& path) { return vh::rbac::fs::cache_tree::pathOf(path) == "/"; }

std::optional<Setting> settingOf(const Target& t) {
    for (const auto& pin : Settings::pins(t.any->vault->id))
        if (pin.entry_id == t.entry->id) return pin.setting;
    return std::nullopt;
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
    namespace d = fs_local_detail;
    return d::Names(actor, vaultId).in(d::viewOf(d::target(actor, vaultId, path), path));
}

namespace fs_local_detail {

// The vault's engine now: every change of the vault's settings replaces it. Null: it has no bucket any more.
std::shared_ptr<vh::storage::CloudEngine> engineNow(const uint32_t vaultId) {
    const auto& manager = vh::runtime::Deps::get().storageManager;
    auto engine = std::dynamic_pointer_cast<vh::storage::CloudEngine>(manager ? manager->getEngine(vaultId) : nullptr);
    return engine && !engine->remotes().empty() ? engine : nullptr;
}

constexpr const char* kTimeIsUp = "the time for one run is up";
constexpr const char* kVaultChanged = "the vault was changed: its files stay on this server's disk now";

// The vault for this run, or the refusal that names the one under way.
Jobs::RunPtr claim(const Actor& actor, const uint32_t vaultId, const Target& t, const std::filesystem::path& path,
                   const Job::Kind kind, const Count& total) {
    const auto [run, busy] = Jobs::instance()->claim(vaultId, {.kind = kind, .path = path, .folder = t.entry->isDirectory(),
                                                               .by = actor->name(), .total = total});
    if (run) return run;
    const bool seen = Names(actor, vaultId).sees(busy->path, busy->folder);
    throw Refused("local_job_running", fmt::format(
        "{} is already {} {} ({} of {} files done), and a vault does one such thing at a time. Try again when it has ended",
        busy->by, busy->kind == Job::Kind::Free ? "freeing this server's disk of" : "downloading files to keep",
        seen ? busy->path.string() : std::string("something you can't see"), busy->done.files, busy->total.files));
}

struct KeepPlan {
    Target at;
    KeepReport report;
    std::vector<FilePtr> missing;
    Jobs::RunPtr run{};   // files have to be downloaded, and it is to happen
};

enum class Go {
    Report,             // change nothing
    UnlessItDownloads,  // `vh fs keep set` without --yes
    Yes
};

enum class Way {
    Keep,    // a cache vault: "Keep on server"
    LetGo,
    OnDisk   // a hybrid vault: stored on disk
};

KeepPlan planSet(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const Way way, const Go go) {
    KeepPlan plan{.at = target(actor, vaultId, path), .report = {}, .missing = {}};
    const auto& t = plan.at;
    auto& report = plan.report;
    const bool store = way == Way::OnDisk;
    requireEdit(actor, vaultId, store ? "fs.store" : "fs.keep");
    if (store) requireTopLevel(t, path);
    else if (t.everything_stays) throw Invalid(*t.everything_stays);
    const auto& engine = *t.engine;

    report.free_space = engine.freeSpace();
    if (way != Way::LetGo && !(store && isRoot(path))) {
        // What a folder below lets go stays let go.
        const space::Pins pins(vaultId);
        const auto letGo = [&](const File& f) {
            const auto found = store ? std::nullopt : pins.at(f.path);
            return found && found->setting != Setting::Keep && isBelow(found->from, path);
        };
        const auto indexed = vault::remotes::indexReadOnce();
        cost::Reading reading;
        for (const auto& f : filesAt(t, path)) {
            if (engine.onDisk(f) || letGo(*f)) continue;
            const auto size = space::sealedSize(*f);
            const auto [where, remote] = engine.elsewhere(*f, nullptr, indexed, false);
            if (where == Elsewhere::Readable) {
                report.wanted.add(size);
                reading.add(*remote, size);
                plan.missing.push_back(f);
            } else if (where == Elsewhere::Archived) {
                report.archived.add(size);
                name(report.archived_files, f->path);
            } else {
                report.unavailable.add(size);
            }
        }
        for (auto& part : reading.parts())
            report.sources.push_back({.bucket = std::move(part.bucket), .part = part.count, .cost = std::move(part.cost)});
        report.currency = reading.currency;
        report.unpriced = reading.unpriced;
        report.free_space = vh::trash::roomFor(engine, report.wanted.bytes);
        if (report.wanted.bytes > report.free_space)
            throw Refused("fetch_no_space", fmt::format(
                "{} file(s), {}, would have to be downloaded to keep {} on this server, and the vault may only store {} more "
                "here. Nothing was changed", report.wanted.files, vh::fs::ops::bytesToSize(report.wanted.bytes), path.string(),
                vh::fs::ops::bytesToSize(report.free_space)));
        if (!plan.missing.empty() && go == Go::Yes && !mayFetch(actor, vaultId))
            throw Denied("Permission denied: downloading the missing files spends money on the vault's bucket and needs the "
                         "vault's sync trigger permission");
    }
    if (go == Go::Yes || (go == Go::UnlessItDownloads && plan.missing.empty())) {
        if (!plan.missing.empty()) plan.run = claim(actor, vaultId, t, path, Job::Kind::Keep, report.wanted);
        try {
            const auto before = settingOf(t);
            const bool wasCloud = store && space::Pins(vaultId).inCloud(path);
            const auto setting = way == Way::LetGo ? Setting::Vault : Setting::Keep;
            if (store && isRoot(path)) Settings::setDefault(vaultId, setting);
            else if (!Settings::setPin(vaultId, t.entry->id, setting)) throw NotFound("no such entry: " + path.string());
            if (store) auditStore(actor, t, wasCloud, false, false);
            else auditSetting(actor, t, "fs.keep.set", before, setting);
        } catch (...) {
            if (plan.run) Jobs::instance()->release(plan.run);
            throw;
        }
        report.set = true;
    }
    report.view = viewOf(t, path);
    return plan;
}

// The run of a KeepPlan. No permission is asked here, and nothing depends on the request that started it.
void fetch(const KeepPlan& plan, Jobs::Run& run, const std::optional<unsigned int> seconds) {
    const auto vaultId = plan.at.any->vault->id;
    const space::Mover::ByHand byHand(vaultId);
    auto report = plan.report;
    const auto begun = std::chrono::steady_clock::now();
    std::size_t next = 0;
    Count done;
    for (; next < plan.missing.size() && !report.stopped; ++next) {
        const auto size = space::sealedSize(*plan.missing[next]);
        if ((report.stopped = run.stopped())) break;
        if (seconds && next && std::chrono::steady_clock::now() - begun >= std::chrono::seconds(*seconds)) {
            report.stopped = kTimeIsUp;
            break;
        }
        // Hours may have passed since the plan: the vault, the setting and the file are taken as they are now.
        const auto engine = engineNow(vaultId);
        if (!engine) {
            report.stopped = kVaultChanged;
            break;
        }
        if (settingOf(plan.at) != Setting::Keep) {
            report.stopped = "the setting that asked for it was changed";
            break;
        }
        // Deleted since: there is nothing to keep.
        if (const auto f = vh::db::query::fs::File::getFileById(plan.missing[next]->id)) {
            try {
                const Jobs::Run::Arriving arriving(run, *engine, size);
                (void)engine->hydrate(f);
                report.fetched.add(size);
            } catch (const std::exception& e) {
                if (vh::storage::s3::curl::http::cancellationRequested()) {
                    report.stopped = run.stopped();
                    break;
                }
                ++report.failed;
                if (report.failures.size() < kFilesNamed)
                    report.failures.push_back({.path = vh::rbac::fs::cache_tree::pathOf(f->path), .error = e.what()});
                if (std::string_view(e.what()).starts_with("fetch_no_space")) report.stopped = "the disk is full";
            }
        }
        done.add(size);
        run.advance(done);
    }
    for (; next < plan.missing.size(); ++next) report.left.add(space::sealedSize(*plan.missing[next]));
    report.view = viewOf(plan.at, report.view.path);
    run.finish(std::move(report));
}

struct FreePlan {
    Target at;
    std::filesystem::path path;
    space::Choices choices;
    FreeReport report;
    std::vector<FilePtr> candidates;
    Actor actor;           // for the audit record
    Jobs::RunPtr run{};    // something may go, and is to
};

FreePlan planFree(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask) {
    FreePlan plan{.at = target(actor, vaultId, path), .path = path, .choices = {}, .report = {}, .candidates = {}, .actor = actor};
    const auto& t = plan.at;
    auto& report = plan.report;
    requireEdit(actor, vaultId, "fs.free");
    if (t.everything_stays && !t.hybrid()) throw Invalid(*t.everything_stays);
    const auto files = filesAt(t, path);
    if (t.hybrid()) {
        const space::Pins pins(vaultId);
        if (std::ranges::none_of(files, [&](const FilePtr& f) { return pins.inCloud(f->path); }))
            throw Invalid("Nothing at " + path.string() + " is stored in the cloud (vh fs store), so all of it stays on this "
                          "server's disk");
    }
    if (ask.send && ask.archived_ok && ask.confirm != t.any->vault->name)
        throw NeedsConfirmation("archived_only", "Files whose only other copies are archived can't be opened until a restore "
                                                 "has finished, which takes hours and is billed. Confirm it with the vault's "
                                                 "name (--archived-ok --confirm " + t.any->vault->name + ")");

    plan.choices = {.archived_ok = ask.archived_ok, .read_back = mayFetch(actor, vaultId)};
    const space::Decider decider(t.engine, plan.choices);
    const space::Decider strict(t.engine);
    const auto whole = decider.vault();
    cost::Reading readBack;
    cost::ArchivedConditions conditions;
    for (const auto& f : files) {
        const auto size = space::sealedSize(*f);
        report.files.add(size);
        if (!t.engine->onDisk(f)) continue;
        report.here.add(size);
        if (const auto stay = whole ? whole : decider.file(*f)) {
            addStay(report.stays, *f, *stay);
            continue;
        }
        plan.candidates.push_back(f);
        report.goes.add(size);
        const auto unproven = decider.unproven(*f);
        if (!unproven.empty()) report.read_back.add(size);
        for (const auto* remote : unproven) readBack.add(*remote, size);
        if (ask.archived_ok && strict.file(*f) == space::Stay{space::Why::Archived}) {
            report.archived_only.add(size);
            for (const auto& copy : t.engine->currentCopies(*f)) conditions.of(copy);
        }
    }
    report.archived_conditions = std::move(conditions.lines);
    report.read_back_cost = readBack.total();
    report.currency = readBack.currency;
    if (!ask.send) return plan;

    if (!plan.candidates.empty()) plan.run = claim(actor, vaultId, t, path, Job::Kind::Free, report.goes);
    else if (!t.entry->isDirectory() && !report.stays.empty())
        throw Refused("not_releasable", path.string() + " stays on this server: " + space::text(report.stays.front().stay));
    return plan;
}

// The run of a FreePlan. Every decision is the Decider's. A vault's engine is replaced whenever its settings change, and a
// Decider knows only its own: the rest of the files goes on with a new one.
void freeThem(const FreePlan& plan, Jobs::Run& run, const std::optional<unsigned int> seconds) {
    const auto vaultId = plan.at.any->vault->id;
    const space::Mover::ByHand byHand(vaultId);
    auto report = plan.report;
    const auto begun = std::chrono::steady_clock::now();
    std::size_t next = 0, stayed = 0;
    Count before;
    while (next < plan.candidates.size() && !report.stopped) {
        const auto engine = engineNow(vaultId);
        if (!engine) {
            report.stopped = kVaultChanged;
            break;
        }
        space::Decider decider(engine, plan.choices);
        if (const auto whole = decider.vault(); whole && engineNow(vaultId) == engine) {
            report.stopped = space::text(*whole);
            break;
        }
        std::optional<unsigned int> left;
        if (seconds) {
            const auto gone = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - begun).count();
            left = gone >= *seconds ? 0u : *seconds - static_cast<unsigned int>(gone);
        }
        const std::vector<FilePtr> rest(plan.candidates.begin() + static_cast<std::ptrdiff_t>(next), plan.candidates.end());
        const auto part = space::freeAll(*engine, decider, rest, std::nullopt, left, "fs.free", plan.path.string(), {
            .stop = [&]() -> std::optional<std::string> {
                if (auto why = run.stopped()) return why;
                return engineNow(vaultId) == engine ? std::nullopt : std::make_optional(std::string(kVaultChanged));
            },
            .progress = [&](const Count& looked) {
                run.advance({.files = before.files + looked.files, .bytes = before.bytes + looked.bytes});
            }});
        const bool replaced = engineNow(vaultId) != engine && !run.stopped();
        report.freed.files += part.freed.files;
        report.freed.bytes += part.freed.bytes;
        auto got = part.looked_at;
        for (const auto& [f, stay] : part.stayed) {
            if (replaced && f == part.stayed.back().first && stay.why == space::Why::BucketsChanging) {
                --got;   // it was looked at just when the engine went: the new one decides
                continue;
            }
            addStay(report.stays, *f, stay);
            ++stayed;
        }
        for (std::size_t i = 0; i < got; ++i) before.add(space::sealedSize(*rest[i]));
        next += got;
        if (!replaced) report.stopped = part.stopped;
    }
    report.left = plan.candidates.size() - next;
    vh::audit::record({.action = "fs.free",
                       .outcome = report.freed.files ? vh::audit::Outcome::Success : vh::audit::Outcome::Failure,
                       .actor_id = plan.actor->id, .actor = plan.actor->name(), .vault_id = vaultId, .entry_id = plan.at.entry->id,
                       .details = {{"freed", report.freed.files}, {"bytes", report.freed.bytes}, {"stayed", stayed},
                                   {"left", report.left}, {"archived_ok", plan.choices.archived_ok}}},
                      fmt::format("[fs] {} freed {} file(s) ({} bytes) below entry {} of vault {} from this server's disk{}",
                                  plan.actor->name(), report.freed.files, report.freed.bytes, plan.at.entry->id, vaultId,
                                  plan.choices.archived_ok ? ", archived copies accepted" : ""));
    run.finish(std::move(report));
}

}

namespace fs_local_detail {

KeepReport setHere(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const Way way, const bool send) {
    const auto plan = planSet(actor, vaultId, path, way, send ? Go::Yes : Go::UnlessItDownloads);
    const Names names(actor, vaultId);
    if (!plan.run) return names.in(plan.report);
    Jobs::here(*plan.run, [&](Jobs::Run& run) { fetch(plan, run, kMaxRunSeconds); });
    return names.in(*plan.run->snapshot().keep);
}

Begun<KeepReport> beginSetting(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const Way way,
                               const bool apply) {
    auto plan = planSet(actor, vaultId, path, way, apply ? Go::Yes : Go::Report);
    const auto run = plan.run;
    Begun<KeepReport> out{.report = Names(actor, vaultId).in(plan.report), .job = {}};
    if (!run) return out;
    out.job = run->snapshot();
    Jobs::instance()->start(run, [plan = std::move(plan)](Jobs::Run& r) { fetch(plan, r, std::nullopt); });
    return out;
}

}

KeepReport set(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep, const bool send) {
    namespace d = fs_local_detail;
    return d::setHere(actor, vaultId, path, keep ? d::Way::Keep : d::Way::LetGo, send);
}

Begun<KeepReport> beginSet(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep,
                           const bool apply) {
    namespace d = fs_local_detail;
    return d::beginSetting(actor, vaultId, path, keep ? d::Way::Keep : d::Way::LetGo, apply);
}

KeepReport storeOnDisk(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool send) {
    namespace d = fs_local_detail;
    return d::setHere(actor, vaultId, path, d::Way::OnDisk, send);
}

Begun<KeepReport> beginStoreOnDisk(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path,
                                   const bool apply) {
    namespace d = fs_local_detail;
    return d::beginSetting(actor, vaultId, path, d::Way::OnDisk, apply);
}

KeepView clear(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.keep");
    if (t.hybrid()) throw Invalid(*t.everything_stays);
    if (const auto before = d::settingOf(t)) {
        d::Settings::clearPin(t.entry->id);
        d::auditSetting(actor, t, "fs.keep.clear", before, std::nullopt);
    }
    return d::Names(actor, vaultId).in(d::viewOf(t, path));
}

namespace fs_local_detail {

// Where a file would be read back from: a bucket that can give it at once, else the first one.
const vh::storage::Remote& readFrom(const vh::storage::CloudEngine& engine, const std::vector<vh::storage::CloudEngine::Copy>& copies) {
    const auto from = std::ranges::find_if(copies, [](const auto& c) {
        return c.archive.state == vh::storage::s3::archive::State::Readable;
    });
    return from != copies.end() ? *from->remote : *engine.remotes().front();
}

}

CloudReport storeInCloud(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const CloudAsk& ask) {
    namespace d = fs_local_detail;
    namespace space = d::space;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.store");
    d::requireTopLevel(t, path);
    if (const auto why = space::cloudRefusal(vaultId, t.engine.get())) throw Refused("cloud_unavailable", *why);
    const auto& engine = *t.engine;

    CloudReport report;
    for (const auto& remote : engine.remotes()) report.buckets.push_back(remote->row().name);

    // What new files are written with: at the path, and in each folder below it that has a tier of its own.
    cost::ArchivedConditions conditions;
    std::set<std::filesystem::path> places{path};
    for (const auto& remote : engine.remotes())
        for (const auto& tier : vh::db::query::fs::DirectoryTier::list(remote->ref()))
            if (d::isBelow(tier.path, path)) places.insert(tier.path);
    for (const auto& place : places)
        for (const auto& tier : cost::archiveTiersAt(engine, place)) {
            report.archived = true;
            conditions.of(tier);
        }

    if (!d::isRoot(path)) {
        const space::Decider decider(t.engine, {.automatic = true}, space::Pins(vaultId).with(path, d::Setting::Cloud, true));
        const auto whole = decider.vault();
        const auto indexed = vault::remotes::indexReadOnce();
        cost::Reading reading;
        for (const auto& f : d::filesAt(t, path)) {
            const auto size = space::sealedSize(*f);
            report.files.add(size);
            const auto copies = engine.currentCopies(*f, indexed);
            if (!copies.empty() && std::ranges::none_of(copies, [](const auto& c) {
                    return c.archive.state == vh::storage::s3::archive::State::Readable;
                })) {
                report.archived = true;
                report.archived_files.add(size);
                for (const auto& copy : copies) conditions.of(copy);
            }
            reading.add(d::readFrom(engine, copies), size);
            if (!engine.onDisk(f)) continue;
            report.here.add(size);
            if (const auto stay = whole ? whole : decider.file(*f)) d::addStay(report.stays, *f, *stay);
            else report.goes.add(size);
        }
        report.read_cost = reading.total();
        report.currency = reading.currency;
    }
    report.archived_conditions = std::move(conditions.lines);

    if (ask.send) {
        if (report.archived && !ask.archived_ok)
            throw NeedsConfirmation("archived_only", "The bucket archives these files: once they have left this server, opening "
                                                     "one takes a restore first, which takes hours and is billed. Add "
                                                     "--archived-ok if that is what you want");
        const bool wasCloud = space::Pins(vaultId).inCloud(path);
        const bool agreed = ask.archived_ok && report.archived;
        const auto by = agreed ? std::make_optional(actor->id) : std::nullopt;
        if (d::isRoot(path)) d::Settings::setDefault(vaultId, d::Setting::Cloud, by);
        else if (!d::Settings::setPin(vaultId, t.entry->id, d::Setting::Cloud, by)) throw NotFound("no such entry: " + path.string());
        d::auditStore(actor, t, wasCloud, true, agreed);
        report.set = true;
        space::Mover::instance()->wake(vaultId);
    }
    report.view = d::viewOf(t, path);
    return d::Names(actor, vaultId).in(std::move(report));
}

std::vector<Stored> entries(const Actor& actor, const uint32_t vaultId) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, "/");
    if (!t.hybrid()) d::requireTopLevel(t, "/");
    const d::Names names(actor, vaultId);
    const d::space::Pins pins(vaultId);
    std::map<std::string, Stored> found;
    for (const auto& entry : vh::runtime::Deps::get().fsCache->listDir(t.entry->id, false)) {
        if (!entry || entry->isSymlink() || vh::fs::isUploadStagingName(entry->name)) continue;
        if (!names.sees(entry->path, entry->isDirectory())) continue;
        const auto path = vh::rbac::fs::cache_tree::pathOf(entry->path);
        found[path] = {.path = path, .folder = entry->isDirectory(), .cloud = pins.inCloud(path)};
    }
    for (const auto& f : d::filesAt(t, "/")) {
        const auto it = found.find(d::space::topOf(f->path).string());
        if (it == found.end()) continue;
        it->second.files.add(d::space::sealedSize(*f));
        if (t.engine->onDisk(f)) it->second.on_disk.add(d::space::sealedSize(*f));
    }
    for (const auto& lost : d::Settings::lost(vaultId))
        if (const auto it = found.find(d::space::topOf(lost.path).string()); it != found.end()) it->second.lost.add(lost.size_bytes);
    std::vector<Stored> out;
    for (auto& [_, entry] : found) out.push_back(std::move(entry));
    return out;
}

FreeReport free(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask) {
    namespace d = fs_local_detail;
    const auto plan = d::planFree(actor, vaultId, path, ask);
    const d::Names names(actor, vaultId);
    if (!plan.run) return names.in(plan.report);
    Jobs::here(*plan.run, [&](Jobs::Run& run) { d::freeThem(plan, run, kMaxRunSeconds); });
    auto report = names.in(*plan.run->snapshot().free);
    if (!plan.at.entry->isDirectory() && !report.stays.empty())
        throw Refused("not_releasable", path.string() + " stays on this server: " + d::space::text(report.stays.front().stay));
    return report;
}

Begun<FreeReport> beginFree(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask) {
    namespace d = fs_local_detail;
    auto plan = d::planFree(actor, vaultId, path, ask);
    const auto run = plan.run;
    Begun<FreeReport> out{.report = d::Names(actor, vaultId).in(plan.report), .job = {}};
    if (!run) return out;
    out.job = run->snapshot();
    Jobs::instance()->start(run, [plan = std::move(plan)](Jobs::Run& r) { d::freeThem(plan, r, std::nullopt); });
    return out;
}

std::optional<Job> job(const Actor& viewer, const uint32_t vaultId) {
    namespace d = fs_local_detail;
    requireActor(viewer);
    const auto run = Jobs::instance()->of(vaultId);
    if (!run) return std::nullopt;
    const d::Names names(viewer, vaultId);
    auto now = run->snapshot();
    if (!names.sees(now.path, now.folder)) return std::nullopt;
    return names.in(std::move(now));
}

Job stopJob(const Actor& actor, const uint32_t vaultId, const uint64_t id) {
    namespace d = fs_local_detail;
    requireActor(actor);
    const d::Names names(actor, vaultId);
    const auto run = Jobs::instance()->of(vaultId);
    const auto now = run ? run->snapshot() : Job{};
    if (!run || !names.sees(now.path, now.folder) || now.id != id || now.finished_at)
        throw Refused("local_job_not_running", "that isn't running any more");
    d::requireEdit(actor, vaultId, "fs.free");
    run->stop(actor->name());
    vh::audit::record({.action = "fs.local.stop", .outcome = vh::audit::Outcome::Success, .actor_id = actor->id,
                       .actor = actor->name(), .vault_id = vaultId, .details = {{"job", id}, {"started_by", now.by}}},
                      fmt::format("[fs] {} stopped what {} started in vault {}", actor->name(), now.by, vaultId));
    return names.in(run->snapshot());
}

Status status(const Actor& actor, const uint32_t vaultId) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, "/");
    Status out;
    if (t.keeps == vh::vault::local_space::Keeps::WhatItNeeds) {
        out.cannot = d::space::Decider(t.engine).vault();
        out.limit = d::Settings::limit(vaultId);
        if (out.limit) out.checked = d::Settings::measured(vaultId);
    } else {
        out.cannot = d::space::Stay{t.hybrid() ? d::space::Why::OnDisk : d::space::Why::NotCache};
    }
    if (t.engine)
        for (const auto& lost : d::Settings::lost(vaultId)) out.lost.add(lost.size_bytes);
    const d::space::Pins pins(vaultId);
    if (t.hybrid())
        out.hybrid = Status::Hybrid{.cloud = pins.inCloud("/"), .unavailable = d::space::cloudRefusal(vaultId, t.engine.get()),
                                    .last_run = d::space::Mover::instance()->last(vaultId)};
    cost::Reading reading;
    const auto indexed = vault::remotes::indexReadOnce();
    for (const auto& f : d::filesAt(t, "/")) {
        const auto size = d::space::sealedSize(*f);
        const bool cloud = out.hybrid && pins.inCloud(f->path);
        out.files.add(size);
        if (cloud) out.hybrid->files.add(size);
        if (!d::isHere(*t.any, f)) {
            if (!out.hybrid) continue;
            out.hybrid->away.add(size);
            reading.add(d::readFrom(*t.engine, t.engine->currentCopies(*f, indexed)), size);
            continue;
        }
        out.on_disk.add(size);
        if (cloud) out.hybrid->leaving.add(size);
        else if (!out.hybrid && pins.keeps(f->path)) out.kept.add(size);
    }
    if (out.hybrid) {
        out.hybrid->read_cost = reading.total();
        out.hybrid->currency = reading.currency;
    }
    return out;
}

// ---- wire ------------------------------------------------------------------------------------------------------------------

namespace fs_local_detail {

nlohmann::json staysJson(const std::vector<StayGroup>& stays) {
    auto out = nlohmann::json::array();
    for (const auto& g : stays)
        out.push_back({{"reason", std::string(space::code(g.stay.why))},
                       {"text", space::text(g.stay)},
                       {"remote", g.stay.bucket.empty() ? nlohmann::json(nullptr) : nlohmann::json(g.stay.bucket)},
                       {"files", g.count.files},
                       {"bytes", g.count.bytes},
                       {"paths", g.files},
                       {"waits", space::temporary(g.stay.why)}});
    return out;
}

const char* storeWord(const bool cloud) { return cloud ? "cloud" : "disk"; }

nlohmann::json pathOrNull(const std::optional<std::filesystem::path>& path) {
    return path ? nlohmann::json(path->string()) : nlohmann::json(nullptr);
}

}

nlohmann::json toJson(const KeepView& v) {
    namespace d = fs_local_detail;
    auto below = nlohmann::json::array();
    for (const auto& b : v.below) below.push_back({{"path", b.path.string()}, {"keep", b.keep}});
    return {{"path", v.path.string()},
            {"folder", v.folder},
            {"kept", v.kept},
            {"from", d::pathOrNull(v.from)},
            {"below", std::move(below)},
            {"files", d::countJson(v.files)},
            {"on_disk", d::countJson(v.on_disk)},
            {"remotes", d::copiesJson(v.copies)},
            {"everything_stays", d::orNull(v.everything_stays)},
            {"store", v.cloud ? nlohmann::json(d::storeWord(*v.cloud)) : nlohmann::json(nullptr)},
            {"archived_ok", v.archived_ok ? nlohmann::json{{"at", vh::db::encoding::timestampToString(v.archived_ok->at)},
                                                           {"by", v.archived_ok->by.empty() ? nlohmann::json(nullptr)
                                                                                            : nlohmann::json(v.archived_ok->by)}}
                                          : nlohmann::json(nullptr)},
            {"leaving", d::countJson(v.leaving)},
            {"stays", d::staysJson(v.stays)},
            {"lost", d::countJson(v.lost)},
            {"lost_files", v.lost_files}};
}

nlohmann::json toJson(const KeepReport& r) {
    namespace d = fs_local_detail;
    auto failures = nlohmann::json::array();
    for (const auto& f : r.failures) failures.push_back({{"path", f.path}, {"error", f.error}});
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
            {"failures", std::move(failures)},
            {"stopped", d::orNull(r.stopped)},
            {"left", d::countJson(r.left)}};
}

nlohmann::json toJson(const CloudReport& r) {
    namespace d = fs_local_detail;
    return {{"view", toJson(r.view)},
            {"set", r.set},
            {"files", d::countJson(r.files)},
            {"on_disk", d::countJson(r.here)},
            {"goes", d::countJson(r.goes)},
            {"stays", d::staysJson(r.stays)},
            {"buckets", r.buckets},
            {"read_cost", d::orNull(r.read_cost)},
            {"currency", r.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(r.currency)},
            {"archived", r.archived},
            {"archived_files", d::countJson(r.archived_files)},
            {"archived_conditions", r.archived_conditions}};
}

nlohmann::json toJson(const FreeReport& r) {
    namespace d = fs_local_detail;
    return {{"files", d::countJson(r.files)},
            {"on_disk", d::countJson(r.here)},
            {"goes", d::countJson(r.goes)},
            {"stays", d::staysJson(r.stays)},
            {"read_back", d::countJson(r.read_back)},
            {"read_back_cost", d::orNull(r.read_back_cost)},
            {"currency", r.currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(r.currency)},
            {"archived_only", d::countJson(r.archived_only)},
            {"archived_conditions", r.archived_conditions},
            {"freed", d::countJson(r.freed)},
            {"stopped", d::orNull(r.stopped)},
            {"left", r.left}};
}

nlohmann::json toJson(const Job& j) {
    namespace d = fs_local_detail;
    using vh::db::encoding::timestampToString;
    return {{"id", j.id},
            {"kind", j.kind == Job::Kind::Free ? "free" : "keep"},
            {"path", j.path.string()},
            {"folder", j.folder},
            {"started_by", j.by},
            {"started_at", timestampToString(j.started_at)},
            {"finished_at", j.finished_at ? nlohmann::json(timestampToString(*j.finished_at)) : nlohmann::json(nullptr)},
            {"done", d::countJson(j.done)},
            {"total", d::countJson(j.total)},
            {"stopping", j.stopping},
            {"error", d::orNull(j.error)},
            {"keep", j.keep ? toJson(*j.keep) : nlohmann::json(nullptr)},
            {"free", j.free ? toJson(*j.free) : nlohmann::json(nullptr)}};
}

nlohmann::json toJson(const Status& s) {
    namespace d = fs_local_detail;
    auto stays = nlohmann::json::array();
    if (s.checked && s.checked->stays.is_object())
        for (const auto& [reason, count] : s.checked->stays.items())
            stays.push_back({{"reason", reason}, {"files", count.at("files")}, {"bytes", count.at("bytes")}});
    auto hybrid = nlohmann::json(nullptr);
    if (const auto& h = s.hybrid) {
        auto run = nlohmann::json(nullptr);
        if (const auto& last = h->last_run) {
            auto why = nlohmann::json::array();
            for (const auto& [reason, count] : last->stays)
                why.push_back({{"reason", std::string(d::space::code(reason))}, {"text", d::space::text({.why = reason})},
                               {"files", count.files}, {"bytes", count.bytes}, {"waits", d::space::temporary(reason)}});
            run = {{"at", vh::db::encoding::timestampToString(last->at)}, {"freed", d::countJson(last->freed)},
                   {"left", d::countJson(last->left)}, {"stays", std::move(why)}, {"stopped", d::orNull(last->stopped)}};
        }
        hybrid = {{"new_entries", d::storeWord(h->cloud)}, {"unavailable", d::orNull(h->unavailable)},
                  {"files", d::countJson(h->files)}, {"leaving", d::countJson(h->leaving)}, {"away", d::countJson(h->away)},
                  {"read_cost", d::orNull(h->read_cost)},
                  {"currency", h->currency.empty() ? nlohmann::json(nullptr) : nlohmann::json(h->currency)}, {"last_run", std::move(run)}};
    }
    return {{"hybrid", std::move(hybrid)},
            {"lost", d::countJson(s.lost)},
            {"cannot", s.cannot ? nlohmann::json{{"reason", std::string(d::space::code(s.cannot->why))},
                                                 {"text", d::space::text(*s.cannot)}}
                                : nlohmann::json(nullptr)},
            {"files", d::countJson(s.files)},
            {"on_disk", d::countJson(s.on_disk)},
            {"kept", d::countJson(s.kept)},
            {"limit_bytes", d::orNull(s.limit)},
            {"checked", s.checked ? nlohmann::json{{"at", vh::db::encoding::timestampToString(s.checked->at)},
                                                   {"on_disk_bytes", s.checked->bytes},
                                                   {"stays", std::move(stays)}}
                                  : nlohmann::json(nullptr)}};
}

// ---- listings -----------------------------------------------------------------------------------------------------------------

Listing::Listing(const uint32_t vaultId) {
    const auto& manager = vh::runtime::Deps::get().storageManager;
    engine_ = std::dynamic_pointer_cast<vh::storage::CloudEngine>(manager ? manager->getEngine(vaultId) : nullptr);
    if (engine_ && engine_->remotes().empty()) engine_ = nullptr;
    if (!engine_) return;
    keeps_ = vh::vault::local_space::behaviourOf(vaultId, engine_.get()).keeps;
    if (keeps_ != vh::vault::local_space::Keeps::Everything) pins_.emplace(vaultId);
}

bool Listing::inCloud(const vh::fs::model::Entry& of) const { return pins_ && pins_->inCloud(of.path); }

std::string Listing::word(const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isDirectory() || of.isSymlink() || of.size_bytes == 0) return {};
    if (!engine_->onDisk(std::make_shared<vh::fs::model::File>(static_cast<const vh::fs::model::File&>(of)))) return "no";
    if (!pins_) return "yes";
    if (keeps_ == vh::vault::local_space::Keeps::ByEntry) return pins_->inCloud(of.path) ? "leaving" : "yes";
    return pins_->keeps(of.path) ? "kept" : "yes";
}

// Whether a file in it that is to leave this disk hasn't yet. All of a folder that is stored in the cloud goes: any bytes below
// its directory are some that haven't.
bool Listing::holdsLeaving(const vh::fs::model::Entry& folder) const {
    std::error_code ec;
    const auto root = folder.backing_path.is_absolute()
                          ? folder.backing_path : engine_->paths->absPath(folder.backing_path, vh::fs::model::PathType::BACKING_ROOT);
    for (std::filesystem::recursive_directory_iterator it(root, std::filesystem::directory_options::skip_permission_denied, ec),
         end; !ec && it != end; it.increment(ec)) {
        std::error_code one;
        if (it->is_regular_file(one) && it->file_size(one) > 0) return true;
    }
    return false;
}

void Listing::annotate(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isSymlink()) return;
    if (keeps_ == vh::vault::local_space::Keeps::WhatItNeeds) entry["kept"] = pins_->keeps(of.path);
    const bool here = !of.isDirectory() && (of.size_bytes == 0 || word(of) != "no");
    if (!of.isDirectory()) entry["on_disk"] = here;
    if (keeps_ != vh::vault::local_space::Keeps::ByEntry || of.path == "/") return;
    const bool cloud = pins_->inCloud(of.path);
    entry["store"] = fs_local_detail::storeWord(cloud);
    if (cloud) entry["leaving"] = of.isDirectory() ? holdsLeaving(of) : here && of.size_bytes > 0;
}

void Listing::describe(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    annotate(entry, of);
    if (engine_ && !of.isDirectory() && !of.isSymlink())
        entry["remotes"] = fs_local_detail::copiesJson(copiesOf(*engine_, static_cast<const vh::fs::model::File&>(of)));
}

}
