#include "vault/RemoteRemoval.hpp"

#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/sync/TrashPurge.hpp"
#include "db/query/vault/RemoteDetach.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/ops/file.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "vault/Content.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <fmt/ranges.h>

#include <filesystem>
#include <unordered_set>

namespace vh::vault::remotes {

namespace remote_removal_detail {

constexpr std::size_t kPathsShown = 5;

void add(RemovalPlan::Part& part, const uint64_t bytes, const std::filesystem::path& path) {
    ++part.files;
    part.bytes += bytes;
    if (part.paths.size() < kPathsShown) part.paths.push_back(path.string());
}

std::string sized(const RemovalPlan::Part& part) {
    return fmt::format("{} file(s) ({})", part.files, vh::fs::ops::bytesToSize(part.bytes));
}

std::string named(const RemovalPlan::Part& part) {
    return fmt::format("{}{}", fmt::join(part.paths, ", "), part.files > part.paths.size() ? ", ..." : "");
}

}

RemovalPlan planRemoval(const storage::CloudEngine& engine, const storage::Remote& remote) {
    namespace d = remote_removal_detail;
    using storage::s3::archive::State;
    RemovalPlan out;
    const auto vaultId = remote.ref().vault_id;
    const auto indexed = indexReadOnce();
    for (const auto& f : db::query::fs::File::listFilesInDir(vaultId)) {
        if (!f || !f->object_uid || vh::fs::isUploadStagingName(f->name)) continue;
        const auto bytes = f->encryption_iv.empty() ? content::newSealedSize(f->size_bytes)
                                                    : content::sealedSizeOf(f->size_bytes, f->encryption_iv);
        ++out.files;
        out.bytes += bytes;
        bool here = false, readableHere = false, fetchable = false, elsewhere = false, readableElsewhere = false;
        for (const auto& copy : engine.currentCopies(*f, indexed)) {
            const bool own = copy.remote->ref() == remote.ref();
            const bool readable = copy.archive.state == State::Readable;   // a restored copy is only lent
            (own ? here : elsewhere) = true;
            if (readable) (own ? readableHere : readableElsewhere) = true;
            if (own) fetchable = !copy.archive.blocksRead() && remote.allowsReads();
        }
        if (!here) continue;
        ++out.held;
        if (readableElsewhere || (f->encryption_iv.empty() && f->size_bytes == 0)) continue;   // an empty file has no content

        const bool onDisk = engine.onDisk(f);
        if (elsewhere) {
            if (!onDisk && readableHere) d::add(out.only_archived, bytes, f->path);
            continue;
        }
        d::add(onDisk ? out.disk_only : out.only_copy, bytes, f->path);
        if (!onDisk && !fetchable) ++out.unreadable;
        out.needed.push_back(f);
    }

    // A file in the trash can be restored until the first bucket has deleted it.
    std::unordered_set<uint32_t> purging;
    for (const auto& each : engine.remotes())
        for (const auto& [id, _] : db::query::sync::TrashPurge::deletedIn(each->ref())) purging.insert(id);
    for (const auto& t : db::query::fs::File::listTrashedFiles(vaultId)) {
        if (!t || !t->object_uid || t->size_bytes == 0 || purging.contains(t->id)) continue;
        std::error_code ec;
        auto path = t->backing_path;
        if (!path.empty() && !path.is_absolute() && engine.paths)
            path = engine.paths->absPath(path, fs::model::PathType::BACKING_ROOT);
        if (!path.empty() && std::filesystem::exists(path, ec)) continue;
        const auto key = engine.objectKeyOf(*t);
        bool here = false, elsewhere = false;
        for (const auto& each : engine.remotes())
            if (indexed(*each, key)) (each->ref() == remote.ref() ? here : elsewhere) = true;
        if (here && !elsewhere) d::add(out.trash, content::newSealedSize(t->size_bytes), t->path);
    }
    out.versions = db::query::vault::RemoteDetach::historyInBucketOnly(remote.ref());

    out.free_space = engine.freeSpace();
    if (out.only_copy.files) {
        namespace pricing = storage::s3::pricing;
        sync::model::S3CostEstimate fetched;
        fetched.get_requests = out.only_copy.files;
        fetched.planned_body_download_bytes = out.only_copy.bytes;
        const auto report = pricing::estimatePlannedS3Sync(remote, fetched,
                                                           {.mode = pricing::PriceEstimateMode::BudgetConservative});
        if (report.available) {
            out.fetch_cost = report.estimated_cost;
            out.currency = report.currency;
        } else {
            out.unpriced = report.unavailable_reason;
        }
    }
    return out;
}

std::vector<Blocker> removalBlockers(const RemovalPlan& plan, const model::VaultRemote& remote, const RemovalChoices choices) {
    namespace d = remote_removal_detail;
    std::vector<Blocker> out;
    if (plan.only_copy.files && !choices.fetch_first)
        out.push_back({"only_copy", fmt::format(
            "{} of the vault are only in remote {}: {}. Wait until another bucket has them (vh vault remote list), or bring "
            "them to this server's disk first (--fetch-first)", d::sized(plan.only_copy), remote.name,
            d::named(plan.only_copy))});
    else if (plan.unreadable)
        out.push_back({"only_copy", fmt::format(
            "{} of the {} file(s) that are only in remote {} can't be fetched now: {}. {}", plan.unreadable,
            plan.only_copy.files, remote.name, d::named(plan.only_copy),
            remote.state == model::RemoteState::Paused
                ? "The remote is paused: resume it first (vh vault remote set --resume)"
                : "Restore what is archived there (vh fs restore), and see that its access isn't none (vh vault remote "
                  "status)")});
    else if (plan.only_copy.bytes > plan.free_space)
        out.push_back({"fetch_no_space", fmt::format(
            "{} would have to be fetched from remote {} first, and the vault may only store {} more here",
            d::sized(plan.only_copy), remote.name, vh::fs::ops::bytesToSize(plan.free_space))});
    if (plan.trash.files)
        out.push_back({"only_copy", fmt::format(
            "{} in the trash are only in remote {}: {}. Restore them, or let the next sync pass empty the trash",
            d::sized(plan.trash), remote.name, d::named(plan.trash))});
    if (plan.versions)
        out.push_back({"only_copy", fmt::format(
            "{} earlier version(s) of files are only in the history of remote {}: restore or delete them first (vh recovery)",
            plan.versions, remote.name)});
    if (plan.only_archived.files && !choices.archived_ok)
        out.push_back({"only_archived_copies", fmt::format(
            "{} of the vault are not on this server's disk, and the other buckets have them archived only: {}. Opening one "
            "would need a restore first, which takes hours and is billed. Confirm that with --archived-ok",
            d::sized(plan.only_archived), d::named(plan.only_archived))});
    return out;
}

}
