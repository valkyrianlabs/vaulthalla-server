#include "ops/FsLocal.hpp"

#include "audit/Trail.hpp"
#include "db/encoding/timestamp.hpp"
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
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "storage/s3/provider/Provider.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "trash/Purge.hpp"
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
        return view;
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

KeepView viewOf(const Target& t, const std::filesystem::path& path) {
    namespace rules = vh::rbac::fs::cache_tree;
    KeepView view{.path = path, .folder = t.entry->isDirectory(), .everything_stays = t.everything_stays};
    const space::Pins pins(t.any->vault->id);
    if (const auto setting = pins.at(path)) {
        view.kept = setting->keep;
        view.from = setting->from;
    }
    if (view.folder) {
        const auto top = rules::pathOf(path);
        for (const auto& pin : pins.all())
            if (const auto at = rules::pathOf(pin.path); at != top && at.starts_with(top == "/" ? top : top + "/"))
                view.below.push_back({.path = at, .keep = pin.keep});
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

KeepPlan planSet(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep, const Go go) {
    KeepPlan plan{.at = target(actor, vaultId, path), .report = {}, .missing = {}};
    const auto& t = plan.at;
    auto& report = plan.report;
    requireEdit(actor, vaultId, "fs.keep");
    if (t.everything_stays) throw Invalid(*t.everything_stays);
    const auto& engine = *t.engine;

    report.free_space = engine.freeSpace();
    if (keep) {
        // What a folder below lets go stays let go.
        const space::Pins pins(vaultId);
        const auto top = vh::rbac::fs::cache_tree::pathOf(path);
        const auto letGo = [&](const File& f) {
            const auto setting = pins.at(f.path);
            if (!setting || setting->keep) return false;
            const auto from = setting->from.string();
            return from != top && from.starts_with(top == "/" ? top : top + "/");
        };
        const auto indexed = vault::remotes::indexReadOnce();
        std::map<const vh::storage::Remote*, Count> from;
        for (const auto& f : filesAt(t, path)) {
            if (engine.onDisk(f) || letGo(*f)) continue;
            const auto size = space::sealedSize(*f);
            const auto [where, remote] = engine.elsewhere(*f, nullptr, indexed, false);
            if (where == Elsewhere::Readable) {
                report.wanted.add(size);
                from[remote].add(size);
                plan.missing.push_back(f);
            } else if (where == Elsewhere::Archived) {
                report.archived.add(size);
                name(report.archived_files, f->path);
            } else {
                report.unavailable.add(size);
            }
        }
        for (const auto& [remote, part] : from)
            report.sources.push_back({.bucket = remote->row().name, .part = part,
                                      .cost = downloadCost(*remote, part, report.currency, report.unpriced)});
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
            if (!Settings::setPin(vaultId, t.entry->id, keep)) throw NotFound("no such entry: " + path.string());
            auditSetting(actor, t, "fs.keep.set", before, keep);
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
        if (settingOf(plan.at) != true) {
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

void addStay(FreeReport& report, const File& f, const space::Stay& stay) {
    auto it = std::ranges::find(report.stays, stay, &FreeReport::Group::stay);
    if (it == report.stays.end()) it = report.stays.insert(report.stays.end(), {.stay = stay});
    it->count.add(space::sealedSize(f));
    name(it->files, f.path);
}

FreePlan planFree(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const FreeAsk& ask) {
    using vh::storage::s3::provider::tierConditions;
    FreePlan plan{.at = target(actor, vaultId, path), .path = path, .choices = {}, .report = {}, .candidates = {}, .actor = actor};
    const auto& t = plan.at;
    auto& report = plan.report;
    requireEdit(actor, vaultId, "fs.free");
    if (t.everything_stays) throw Invalid(*t.everything_stays);
    if (ask.send && ask.archived_ok && ask.confirm != t.any->vault->name)
        throw NeedsConfirmation("archived_only", "Files whose only other copies are archived can't be opened until a restore "
                                                 "has finished, which takes hours and is billed. Confirm it with the vault's "
                                                 "name (--archived-ok --confirm " + t.any->vault->name + ")");

    plan.choices = {.archived_ok = ask.archived_ok, .read_back = mayFetch(actor, vaultId)};
    const space::Decider decider(t.engine, plan.choices);
    const space::Decider strict(t.engine);
    const auto whole = decider.vault();
    std::map<const vh::storage::Remote*, Count> readBack;
    std::set<std::string> classes;
    for (const auto& f : filesAt(t, path)) {
        const auto size = space::sealedSize(*f);
        report.files.add(size);
        if (!t.engine->onDisk(f)) continue;
        report.here.add(size);
        if (const auto stay = whole ? whole : decider.file(*f)) {
            addStay(report, *f, *stay);
            continue;
        }
        plan.candidates.push_back(f);
        report.goes.add(size);
        const auto unproven = decider.unproven(*f);
        if (!unproven.empty()) report.read_back.add(size);
        for (const auto* remote : unproven) readBack[remote].add(size);
        if (ask.archived_ok && strict.file(*f) == space::Stay{space::Why::Archived}) {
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
        if (const auto one = downloadCost(*remote, part, report.currency, unpriced)) cost += std::strtod(one->c_str(), nullptr);
    if (!readBack.empty() && !unpriced) report.read_back_cost = fmt::format("{:.2f}", cost);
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
            addStay(report, *f, stay);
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

KeepReport set(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep,
               const bool send) {
    namespace d = fs_local_detail;
    const auto plan = d::planSet(actor, vaultId, path, keep, send ? d::Go::Yes : d::Go::UnlessItDownloads);
    const d::Names names(actor, vaultId);
    if (!plan.run) return names.in(plan.report);
    Jobs::here(*plan.run, [&](Jobs::Run& run) { d::fetch(plan, run, kMaxRunSeconds); });
    return names.in(*plan.run->snapshot().keep);
}

Begun<KeepReport> beginSet(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path, const bool keep,
                           const bool apply) {
    namespace d = fs_local_detail;
    auto plan = d::planSet(actor, vaultId, path, keep, apply ? d::Go::Yes : d::Go::Report);
    const auto run = plan.run;
    Begun<KeepReport> out{.report = d::Names(actor, vaultId).in(plan.report), .job = {}};
    if (!run) return out;
    out.job = run->snapshot();
    Jobs::instance()->start(run, [plan = std::move(plan)](Jobs::Run& r) { d::fetch(plan, r, std::nullopt); });
    return out;
}

KeepView clear(const Actor& actor, const uint32_t vaultId, const std::filesystem::path& path) {
    namespace d = fs_local_detail;
    const auto t = d::target(actor, vaultId, path);
    d::requireEdit(actor, vaultId, "fs.keep");
    if (const auto before = d::settingOf(t)) {
        d::Settings::clearPin(t.entry->id);
        d::auditSetting(actor, t, "fs.keep.clear", before, std::nullopt);
    }
    return d::Names(actor, vaultId).in(d::viewOf(t, path));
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
    if (t.engine) {
        out.cannot = d::space::Decider(t.engine).vault();
        out.limit = d::Settings::limit(vaultId);
        if (out.limit) out.checked = d::Settings::measured(vaultId);
    } else {
        out.cannot = d::space::Stay{d::space::Why::NotCache};
    }
    const d::space::Pins pins(vaultId);
    for (const auto& f : d::filesAt(t, "/")) {
        const auto size = d::space::sealedSize(*f);
        out.files.add(size);
        if (!d::isHere(*t.any, f)) continue;
        out.on_disk.add(size);
        if (pins.keeps(f->path)) out.kept.add(size);
    }
    return out;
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
    return {{"cannot", s.cannot ? nlohmann::json{{"reason", std::string(d::space::code(s.cannot->why))},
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
    using vh::sync::model::RemotePolicy;
    const auto policy = engine_ ? std::dynamic_pointer_cast<RemotePolicy>(vh::db::query::sync::Policy::getSync(vaultId)) : nullptr;
    if (policy && policy->strategy == RemotePolicy::Strategy::Cache) pins_.emplace(vaultId);
}

std::string Listing::word(const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isDirectory() || of.isSymlink() || of.size_bytes == 0) return {};
    if (!engine_->onDisk(std::make_shared<vh::fs::model::File>(static_cast<const vh::fs::model::File&>(of)))) return "no";
    return pins_ && pins_->keeps(of.path) ? "kept" : "yes";
}

void Listing::annotate(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    if (!engine_ || of.isSymlink()) return;
    if (pins_) entry["kept"] = pins_->keeps(of.path);
    if (!of.isDirectory()) entry["on_disk"] = of.size_bytes == 0 || word(of) != "no";
}

void Listing::describe(nlohmann::json& entry, const vh::fs::model::Entry& of) const {
    annotate(entry, of);
    if (engine_ && !of.isDirectory() && !of.isSymlink())
        entry["remotes"] = fs_local_detail::copiesJson(copiesOf(*engine_, static_cast<const vh::fs::model::File&>(of)));
}

}
