#include "ops/FsRestore.hpp"

#include "audit/Trail.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/permission/vault/sync/Action.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "recovery/provider/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "sync/model/Action.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/S3Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace vh::ops::fs {

namespace fs_restore_detail {

namespace archive = vh::storage::s3::archive;
using vh::fs::model::File;
using Action = vh::rbac::permission::vault::FilesystemAction;
using SyncPerm = vh::rbac::permission::vault::sync::SyncActionPermissions;

constexpr std::size_t kFailuresShown = 5;

// An object at the path that isn't held here.
struct Candidate {
    std::filesystem::path path;   // in the vault
    std::string key;              // in the bucket
    uint64_t bytes{};
    archive::Status status;
};

std::string keyOf(const std::filesystem::path& path) {
    auto key = path.string();
    key.erase(0, key.find_first_not_of('/'));
    return key;
}

bool below(const std::filesystem::path& folder, const std::string& key) {
    const auto prefix = keyOf(folder);
    return prefix.empty() || key.starts_with(prefix + "/");
}

bool heldHere(const vh::storage::Engine& engine, const File& file) {
    if (file.size_bytes == 0) return true;   // nothing to fetch
    if (file.backing_path.empty()) return false;
    const auto backing = file.backing_path.is_absolute() || !engine.paths
                             ? file.backing_path
                             : engine.paths->absPath(file.backing_path, vh::fs::model::PathType::BACKING_ROOT);
    std::error_code ec;
    return std::filesystem::exists(backing, ec);
}

void add(RestoreGroup& group, const Candidate& c) {
    ++group.files;
    group.bytes += c.bytes;
}

// Another bucket than `except` whose copy of the file needs no restore.
const vh::storage::Remote* readableIn(const vh::storage::CloudEngine& engine, const File& file,
                                      const vh::storage::CloudEngine::IndexLookup& rows,
                                      const vh::storage::Remote* except) {
    for (const auto& copy : engine.currentCopies(file, rows))
        if (copy.remote != except && copy.archive.state == archive::State::Readable) return copy.remote;
    return nullptr;
}

// Which bucket an ask that names none is about: the one that holds the archived copies of the files no bucket has a
// readable copy of. Null: there are none.
const vh::storage::Remote* bucketFor(const vh::storage::CloudEngine& engine,
                                     const std::vector<std::shared_ptr<File>>& files,
                                     const vh::storage::CloudEngine::IndexLookup& rows,
                                     const std::function<bool(const std::filesystem::path&)>& mayRead) {
    const vh::storage::Remote* out = nullptr;
    for (const auto& file : files) {
        if (!file || !mayRead(file->path) || heldHere(engine, *file) || readableIn(engine, *file, rows, nullptr)) continue;
        for (const auto& copy : engine.currentCopies(*file, rows)) {
            if (out && out != copy.remote)
                vh::vault::remotes::refuseUnnamed(*engine.s3Vault(), "The files are archived in more than one: name the "
                                                                     "one to restore in (--remote)");
            out = copy.remote;
        }
    }
    return out;
}

// Asks the provider about one object and keeps the answer in the index. False: no usable answer.
bool ask(const vh::storage::CloudEngine& engine, const vh::storage::Remote& remote, Candidate& c) {
    try {
        const auto head = remote.headObjectKeyStrict(c.key);
        if (!head) return false;
        c.status = head->archive;
        engine.noteArchiveState(remote, c.key, c.status);
        return true;
    } catch (const vh::storage::s3::RequestBudgetExceeded&) {
        throw;
    } catch (const std::exception& e) {
        vh::log::Registry::cloud()->warn("[ops::fs] restore: no answer about an object of vault {}: {}",
                                         engine.vault->id, e.what());
        return false;
    }
}

}

RestoreGroup RestoreReport::toRequest() const {
    RestoreGroup all;
    for (const auto& [cls, group] : archived) {
        all.files += group.files;
        all.bytes += group.bytes;
    }
    return all;
}

RestoreReport restore(const Actor& actor, const RestoreAsk& request) {
    namespace d = fs_restore_detail;
    requireActor(actor);
    if (request.days == 0 || request.days > kMaxRestoreDays)
        throw Invalid(fmt::format("the readable copy can stay 1 to {} days", kMaxRestoreDays));

    const auto& deps = vh::runtime::Deps::get();
    const auto any = deps.storageManager ? deps.storageManager->getEngine(request.vault_id) : nullptr;
    if (!any || !any->vault) throw NotFound("no storage engine for vault " + std::to_string(request.vault_id));

    // The path itself, as every other operation answers for it (hidden equals missing). An object the index knows and
    // the vault doesn't list (a skipped download of an archived object) is found below.
    const auto access = check(actor, request.vault_id, request.path, d::Action::Read);
    if (access == Access::Denied) throw Denied("Permission denied: User cannot read " + request.path.string());
    if (request.send && !vh::rbac::resolver::Vault::has<d::SyncPerm>(
                            {.user = actor, .permission = d::SyncPerm::Trigger, .vault_id = request.vault_id}))
        throw Denied("Permission denied: requesting a restore spends money on the vault's bucket and needs the vault's "
                     "sync trigger permission");

    const auto engine = std::dynamic_pointer_cast<vh::storage::CloudEngine>(any);
    if (!engine || engine->remotes().empty())
        throw Invalid("this vault has no S3 bucket on this server: nothing in it is archived");

    const auto entry = access == Access::Missing ? nullptr
                                                 : deps.fsCache->getEntry(any->vaultPathToFusePath(request.path));
    const bool isFile = entry && !entry->isDirectory();

    RestoreReport report;
    const auto judge = vh::rbac::fs::cache_tree::forAccount(actor, request.vault_id);
    const auto mayRead = [&](const std::filesystem::path& vaultPath) {
        const auto path = vh::rbac::fs::cache_tree::pathOf(vaultPath);
        return judge.allows(d::Action::Lookup, path, true, false) && judge.allows(d::Action::Read, path, true, false);
    };

    std::vector<std::shared_ptr<d::File>> files;
    if (isFile) files.push_back(vh::db::query::fs::File::getFileByPath(request.vault_id, request.path));
    else if (entry) files = vh::db::query::fs::File::listFilesInDir(request.vault_id, request.path, true);

    const bool several = engine->remotes().size() > 1;
    const bool named = !std::holds_alternative<std::monostate>(request.remote);
    const auto rows = vh::vault::remotes::indexReadOnce();
    const auto* bucket = several && !named ? d::bucketFor(*engine, files, rows, mayRead)
                                           : &vh::vault::remotes::resolve(*engine, request.remote);
    std::unordered_map<std::string, std::shared_ptr<d::File>> index;
    if (bucket) {
        if (!bucket->controller())
            throw Invalid("this vault has no S3 bucket on this server: nothing in it is archived");
        if (!bucket->allowsReads())
            throw Conflict("the vault's remote storage is unavailable: nothing can be restored now");
        if (several) report.remote = bucket->row().name;
        if (bucket->providerProfile()) report.tiers = bucket->providerProfile()->storageTiers();
        for (auto& row : vh::db::query::sync::RemoteObjectIndex::listFiles(bucket->ref()))
            if (row) index.emplace(d::keyOf(row->path), row);
    }

    std::vector<d::Candidate> remote;
    std::unordered_set<std::string> listed;   // keys a file of the vault stands for
    const auto consider = [&](const std::shared_ptr<d::File>& file) {
        if (!file) return;
        const auto key = engine->objectKeyOf(*file);
        listed.insert(key);
        if (!mayRead(file->path)) return;
        ++report.seen;
        if (d::heldHere(*engine, *file)) {
            ++report.local;
            return;
        }
        if (several)
            if (const auto* other = d::readableIn(*engine, *file, rows, bucket)) {
                auto& [group, reachable] = report.readable_elsewhere[other->row().name];
                ++group.files;
                group.bytes += file->size_bytes;
                reachable = other->allowsReads();
                if (!named) return;
            }
        const auto row = index.find(key);
        d::Candidate c{.path = file->path, .key = key, .bytes = file->size_bytes, .status = {}};
        if (row != index.end()) {
            c.bytes = row->second->size_bytes;
            c.status = d::archive::fromIndex(row->second->remote_storage_class, row->second->remote_restore_status);
        }
        remote.push_back(std::move(c));
    };

    for (const auto& file : files) consider(file);
    if (!isFile) {
        // path_v0 keys are paths: archived objects no sync pass has downloaded are in the index only.
        if (!engine->opaqueLayout())
            for (const auto& [key, row] : index) {
                const bool exact = key == d::keyOf(request.path);
                if (listed.contains(key) || key.starts_with(".vaulthalla/") || !(exact || d::below(request.path, key)))
                    continue;
                const std::filesystem::path path("/" + key);
                if (!mayRead(path)) continue;
                ++report.seen;
                remote.push_back({.path = path, .key = key, .bytes = row->size_bytes,
                                  .status = d::archive::fromIndex(row->remote_storage_class,
                                                                  row->remote_restore_status)});
            }
        if (!entry && remote.empty()) throw NotFound("no such entry: " + request.path.string());
    }
    report.folder = entry ? !isFile : !(remote.size() == 1 && remote.front().key == d::keyOf(request.path));

    // One file is always asked about. In a folder, only those with a restore under way or done, which the index can't
    // vouch for: everything else stands as the index has it.
    if (!bucket) {   // nothing here is archived without a readable copy; what is left has no copy at all
        report.unknown = remote.size();
        return report;
    }
    std::vector<d::Candidate> toSend;
    std::size_t asked = 0;
    for (auto& c : remote) {
        using enum d::archive::State;
        const bool pending = c.status.state == Restoring || c.status.state == Restored;
        if (!report.folder || (pending && asked < kMaxRestoresPerCall)) {
            ++asked;
            if (!d::ask(*engine, *bucket, c)) {
                ++report.unknown;
                continue;
            }
        }
        switch (c.status.state) {
        case Readable:
            if (report.folder && c.status.storage_class == "INTELLIGENT_TIERING") ++report.unchecked;
            else ++report.readable;
            break;
        case Restoring: d::add(report.restoring, c); break;
        case Restored:
            d::add(report.restored, c);
            if (!report.folder) report.restored_until = c.status.restored_until;
            break;
        case Archived:
            d::add(report.archived[c.status.storage_class], c);
            toSend.push_back(std::move(c));
            break;
        }
    }
    if (!request.send || toSend.empty()) return report;

    const auto batch = std::min(toSend.size(), kMaxRestoresPerCall);
    vh::sync::model::S3CostEstimate planned;
    planned.put_requests = batch;
    std::optional<vh::recovery::provider::metering::PriceReservation> reservation;
    try {
        reservation.emplace(*bucket, planned, "fs.restore", request.path.string());
    } catch (const vh::storage::ContentUnavailable& e) {
        throw Refused("price_budget", e.what());
    }

    report.left = toSend.size();
    uint64_t bytes = 0;
    for (std::size_t i = 0; i < batch && !report.stopped; ++i) {
        auto& c = toSend[i];
        const auto failedOne = [&](const std::string& why) {
            ++report.failed;
            if (report.failures.size() < d::kFailuresShown) report.failures.push_back(c.path.string() + ": " + why);
        };
        try {
            const bool tiering = c.status.storage_class == "INTELLIGENT_TIERING";
            const auto answer = bucket->controller()->restoreObject(
                c.key, {.days = tiering ? std::nullopt : std::make_optional(request.days), .bulk = request.bulk});
            if (answer == vh::storage::s3::RestoreAnswer::NotArchived) {
                ++report.readable;
                c.status.state = d::archive::State::Readable;
            } else {
                if (answer == vh::storage::s3::RestoreAnswer::Requested) ++report.requested, bytes += c.bytes;
                else d::add(answer == vh::storage::s3::RestoreAnswer::Extended ? report.restored : report.restoring, c);
                c.status.state = answer == vh::storage::s3::RestoreAnswer::Extended ? d::archive::State::Restored
                                                                                    : d::archive::State::Restoring;
            }
            --report.left;
            engine->noteArchiveState(*bucket, c.key, c.status);
        } catch (const vh::storage::s3::RequestBudgetExceeded& e) {
            report.stopped = e.what();
        } catch (const vh::storage::s3::RestoreRefused& e) {
            report.stopped = e.what();   // every other object would be refused the same way
        } catch (const std::exception& e) {
            failedOne(e.what());
        }
    }
    reservation->commit();

    const auto entryId = entry ? std::make_optional<uint64_t>(entry->id) : std::nullopt;
    vh::audit::record({.action = "fs.restore",
                       .outcome = report.requested == 0 && (report.stopped || report.failed)
                                      ? vh::audit::Outcome::Failure
                                      : vh::audit::Outcome::Success,
                       .actor_id = actor->id, .actor = actor->name(), .vault_id = request.vault_id,
                       .entry_id = entryId,
                       .details = {{"requested", report.requested}, {"bytes", bytes}, {"failed", report.failed},
                                   {"left", report.left}, {"days", request.days},
                                   {"retrieval_tier", request.bulk ? "bulk" : "standard"}}},
                      fmt::format("[fs] {} requested the restore of {} archived file(s) ({} bytes) below entry {} in "
                                  "vault {}", actor->name(), report.requested, bytes,
                                  entryId ? std::to_string(*entryId) : "?", request.vault_id));
    return report;
}

}
