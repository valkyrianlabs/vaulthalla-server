#include "storage/Engine.hpp"
#include "config/Registry.hpp"
#include "vault/model/Vault.hpp"
#include "vault/model/S3Vault.hpp"
#include "sync/model/Operation.hpp"
#include "fs/model/Path.hpp"
#include "fs/metadata/Magic.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/vault/Vault.hpp"
#include "db/query/sync/Event.hpp"
#include "vault/EncryptionManager.hpp"
#include "fs/Filesystem.hpp"
#include "sync/model/Policy.hpp"
#include "fs/ops/file.hpp"
#include "log/Registry.hpp"
#include "sync/model/Event.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/GcmFileReader.hpp"
#include "storage/Vhf1FileReader.hpp"
#include "vault/Content.hpp"
#include "vault/LocalSpace.hpp"
#include "fs/cache/Registry.hpp"
#include "runtime/Deps.hpp"
#include "crypto/util/encrypt.hpp"
#include "preview/cache/Store.hpp"
#include "recovery/Store.hpp"
#include "trash/Hold.hpp"
#include "trash/Room.hpp"
#include "recovery/local/Versions.hpp"
#include "db/Transactions.hpp"
#include "mirror/Contents.hpp"

#include <cerrno>
#include <cstring>
#include <system_error>

using namespace vh::fs::model;
using namespace vh::fs;
using namespace vh::crypto;
using namespace vh::config;
using namespace vh::storage;
using namespace vh::fs::ops;
using namespace std::chrono;
using namespace vh::fs::metadata;

namespace vh::storage {
    Engine::Engine(const std::shared_ptr<vault::model::Vault> &vault)
        : vault(vault),
          sync(db::query::sync::Policy::getSync(vault->id)),
          paths(std::make_shared<Path>(makeAbsolute(vault->effectiveFuseName()), vault->mount_point)),
          encryptionManager(std::make_shared<vault::EncryptionManager>(vault->id, vault->uid)) {
        if (!db::query::vault::Vault::vaultRootExists(vault->id)) Filesystem::mkVault(
            paths->absRelToRoot(paths->vaultRoot, PathType::FUSE_ROOT), vault->id);
        if (!fs::exists(paths->cacheRoot)) fs::create_directories(paths->cacheRoot);
    }

    std::shared_ptr<sync::model::Event> Engine::newSyncEvent(const uint8_t trigger, const uint32_t remoteId) {
        std::shared_ptr<sync::model::Event> unsaved;
        {
            std::scoped_lock lock(syncEventMutex_);
            if (const auto it = unsavedSyncEvents_.find(remoteId); it != unsavedSyncEvents_.end()) {
                unsaved = std::move(it->second);
                unsavedSyncEvents_.erase(it);
            }
        }
        if (unsaved) {
            // Retry a failed final save once. A normally completed pass has already persisted its result.
            try {
                db::query::sync::Event::upsert(unsaved);
            } catch (const std::exception& e) {
                log::Registry::storage()->error("[StorageEngine] Vault {}: the previous sync event could not be saved: {}",
                                                vault->id, e.what());
            }
        }

        auto event = std::make_shared<sync::model::Event>();
        event->vault_id = vault->id;
        event->status = sync::model::Event::Status::RUNNING;
        event->trigger = static_cast<sync::model::Event::Trigger>(trigger);
        event->start();
        event->config_hash = sync->config_hash;
        if (remoteId != 0) event->remote_id = remoteId;
        db::query::sync::Event::create(event);
        std::scoped_lock lock(syncEventMutex_);
        latestSyncEvent = event;
        return event;
    }

    void Engine::saveSyncEvent(const std::shared_ptr<sync::model::Event> &event) {
        const auto remoteId = event->remote_id.value_or(0);
        {
            std::scoped_lock lock(syncEventMutex_);
            unsavedSyncEvents_[remoteId] = event;
        }
        db::query::sync::Event::upsert(event);
        std::scoped_lock lock(syncEventMutex_);
        unsavedSyncEvents_.erase(remoteId);
    }

    bool Engine::isDirectory(const fs::path &rel_path) const {
        return db::query::fs::Directory::isDirectory(vault->id, rel_path);
    }

    bool Engine::isFile(const fs::path &rel_path) const {
        return db::query::fs::File::isFile(vault->id, rel_path);
    }

    namespace {
        class EngineEmptyReader final : public PlaintextReader {
        public:
            explicit EngineEmptyReader(Generation g) : generation_(std::move(g)) {}
            [[nodiscard]] uint64_t size() const override { return 0; }
            std::size_t read(uint64_t, std::span<uint8_t>) override { return 0; }
            [[nodiscard]] const Generation &generation() const override { return generation_; }
        private:
            Generation generation_;
        };
    }

    std::unique_ptr<PlaintextReader> Engine::openPlaintextReader(const std::shared_ptr<File> &f,
                                                                 const ReaderOptions options) const {
        if (!f) throw std::invalid_argument("Cannot read a null file");
        auto generation = generationOf(*f);
        if (vault) generation.vault_id = vault->id;
        if (f->size_bytes == 0) return std::make_unique<EngineEmptyReader>(std::move(generation));

        // design/peers/mirror.md "Contents": a mirror's file whose contents have not arrived is fetched from the vault's
        // core first, within a bounded wait; otherwise the open fails with the reason (ContentUnavailable: 503 with
        // the mirror_* code on the HTTP lanes).
        try {
            (void)::vh::mirror::contents::awaitIfPending(*f);
        } catch (const ::vh::mirror::contents::NotReceived& e) {
            throw ContentUnavailable(e.what());
        }

        // What may not even download it is this server's own look at the file, a preview say: nobody opened it.
        if (options.remote != RemoteFetchPolicy::Off) ::vh::vault::local_space::noteUse(*this, *f);
        std::error_code ec;
        if (!fs::exists(f->backing_path, ec)) return openMissingReader(f, options);
        try {
            return openLocalReader(f, options);
        } catch (const std::system_error&) {
            // Freed between the two (vault/LocalSpace.hpp): a reader that has it open keeps it, one that comes later fetches.
            if (fs::exists(f->backing_path, ec)) throw;
            return openMissingReader(f, options);
        }
    }

    std::unique_ptr<PlaintextReader> Engine::openMissingReader(const std::shared_ptr<File> &f,
                                                               const ReaderOptions &) const {
        throw std::runtime_error("File content not found: " + f->path.string());
    }

    std::unique_ptr<PlaintextReader> Engine::openLocalReader(const std::shared_ptr<File> &f,
                                                             const ReaderOptions &options) const {
        if (vh::vault::content::isVhf1(f->encryption_iv)) {
            // Authenticated per chunk: no GCM CTR keystream and no optimistic serving (spec 02 §3.7).
            if (!encryptionManager) throw std::runtime_error("Vault has no encryption key loaded");
            Vhf1FileReader::Params params;
            params.path = f->backing_path;
            params.plaintextSize = f->size_bytes;
            params.generation = generationOf(*f);
            if (vault) params.generation.vault_id = vault->id;
            params.integrityDomain = "file:" + std::to_string(params.generation.vault_id) + ":" + std::to_string(f->id);
            params.binding = {.vaultUid = encryptionManager->vaultUid(), .generation = f->encryption_iv,
                              .keyVersion = f->encrypted_with_key_version};
            // opaque_v1 (spec 01 §4.1): the header must name the file's uid, the identity of its object in the bucket.
            if (const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(vault);
                s3 && s3->storage_layout == vault::model::StorageLayout::OpaqueV1) {
                if (!f->object_uid) throw IntegrityError("File has no object uid: " + f->path.string());
                params.binding.objectUid = f->object_uid;
            }
            params.key = encryptionManager->keySnapshot(f->encrypted_with_key_version);
            return std::make_unique<Vhf1FileReader>(std::move(params));
        }

        GcmFileReader::Params params;
        params.path = f->backing_path;
        params.plaintextSize = f->size_bytes;
        params.generation = generationOf(*f);
        if (vault) params.generation.vault_id = vault->id;
        params.integrityDomain = "file:" + std::to_string(params.generation.vault_id) + ":" + std::to_string(f->id);
        params.strict = resolveIntegrityPolicy(options.integrity) == IntegrityPolicy::Strict;

        if (!f->encryption_iv.empty()) {
            if (!encryptionManager) throw std::runtime_error("Vault has no encryption key loaded");
            const auto iv = crypto::util::b64_decode(f->encryption_iv);
            if (iv.size() != params.iv.size()) throw std::runtime_error("Invalid stored IV for " + f->path.string());
            std::ranges::copy(iv, params.iv.begin());
            params.key = encryptionManager->keySnapshot(f->encrypted_with_key_version);

            // On a tag mismatch: was the file resealed (new IV) while we read the old one? Then it's a race.
            // Looked up by id (stable across rename/move): only a new IV means the bytes were legitimately replaced.
            params.stillCurrent = [id = f->id, iv = f->encryption_iv]() {
                const auto& cache = runtime::Deps::get().fsCache;
                if (!cache || id == 0) return true;
                const auto entry = std::dynamic_pointer_cast<File>(cache->getEntryById(id));
                return !entry || entry->encryption_iv == iv;
            };
        }
        return std::make_unique<GcmFileReader>(std::move(params));
    }

    std::vector<uint8_t> Engine::decrypt(const std::shared_ptr<File> &f) const {
        const auto context = db::query::fs::File::getEncryptionIVAndVersion(vault->id, f->path);
        if (!context) throw std::runtime_error("No encryption IV found for file: " + f->path.string());
        const auto &[iv_b64, key_version] = *context;
        const auto payload = readFileToVector(f->backing_path);
        if (payload.empty()) throw std::runtime_error("File is empty: " + f->backing_path.string());
        return encryptionManager->decrypt(payload, iv_b64, key_version);
    }

    std::vector<uint8_t> Engine::decrypt(const std::shared_ptr<File> &f, const std::vector<uint8_t> &payload) const {
        if (!f) throw std::invalid_argument("Invalid file for decryption");
        if (payload.empty()) throw std::invalid_argument("Payload for decryption cannot be empty");
        if (f->encryption_iv.empty()) throw std::invalid_argument("File is not encrypted: " + f->path.string());
        const auto context = db::query::fs::File::getEncryptionIVAndVersion(vault->id, f->path);
        if (!context) throw std::runtime_error("No encryption IV found for file: " + f->path.string());
        const auto &[iv_b64, key_version] = *context;
        return encryptionManager->decrypt(payload, iv_b64, key_version);
    }

    std::vector<uint8_t> Engine::decrypt(const unsigned int vaultId, const fs::path &relPath,
                                         const std::vector<uint8_t> &payload) const {
        const auto context = db::query::fs::File::getEncryptionIVAndVersion(vaultId, relPath);
        if (!context) throw std::runtime_error("No encryption IV found for file: " + relPath.string());
        const auto &[iv_b64, key_version] = *context;
        return encryptionManager->decrypt(payload, iv_b64, key_version);
    }

    uintmax_t Engine::getDirectorySize(const fs::path &path) {
        // A vault that has not stored anything yet (a new or S3 vault) has no directory: that is 0 bytes, not an
        // error. Files that vanish mid-walk (uploads, eviction) are skipped rather than failing the whole sum.
        std::error_code ec;
        if (!fs::exists(path, ec) || ec) return 0;

        uintmax_t total = 0;
        fs::recursive_directory_iterator it(path, fs::directory_options::skip_permission_denied, ec);
        if (ec) return 0;
        for (const fs::recursive_directory_iterator end; it != end; it.increment(ec)) {
            if (ec) break;
            std::error_code entryEc;
            if (!it->is_regular_file(entryEc) || entryEc) continue;
            const auto size = it->file_size(entryEc);
            if (!entryEc) total += size;
        }
        return total;
    }

    // This vault's own backing tree (backingPath/<mount_point>), not the shared backing root that holds every vault
    // and the cache (#161: every vault used to report, and be quota-checked against, the sum of all of them).
    uintmax_t Engine::getVaultSize() const { return getDirectorySize(paths->backingVaultRoot); }
    // Derived preview artifacts (<cacheRoot>/derived) are disposable, non-authoritative and bounded globally by
    // caching.max_size, so they are not charged to the vault's quota.
    uintmax_t Engine::getCacheSize() const {
        const auto total = getDirectorySize(paths->cacheRoot);
        const auto derived = getDirectorySize(paths->cacheRoot / "derived");
        return total > derived ? total - derived : 0;
    }
    uintmax_t Engine::getVaultAndCacheTotalSize() const { return getVaultSize() + getCacheSize(); }
    uintmax_t Engine::freeSpace() const {
        return vault ? std::min(quotaLeft(), diskLeft()) : 0;
    }

    uintmax_t Engine::quotaLeft() const {
        if (!vault || vault->quota == 0) return std::numeric_limits<uintmax_t>::max();
        const auto usedWithReserve = getVaultAndCacheTotalSize() + getRecoverySize() + MIN_FREE_SPACE;
        return vault->quota > usedWithReserve ? vault->quota - usedWithReserve : 0;
    }

    uintmax_t Engine::diskLeft() const {
        const auto space = paths ? disk::space(paths->backingRoot) : std::nullopt;
        if (space) return space->writable();
        return vault && vault->quota ? std::numeric_limits<uintmax_t>::max() : 0;   // not known: the quota alone decides
    }

    bool Engine::takes(const uintmax_t needed, const uintmax_t beside) const {
        if (freeSpaceFor(needed) < needed) return false;
        if (beside == 0 || diskLeft() >= needed + beside) return true;
        vh::trash::makeRoomOnDisk(*this, needed + beside);
        return diskLeft() >= needed + beside;
    }

    std::string Engine::whyNoRoom(const uintmax_t needed) const {
        const auto space = paths ? disk::space(paths->backingRoot) : std::nullopt;
        if (space && space->writable() < needed) return "Not enough disk space: " + disk::whyFull(*space);
        return "Not enough space in the vault";
    }

    uintmax_t Engine::freeSpaceFor(const uintmax_t needed) const { return vh::trash::makeRoom(*this, needed); }

    // Retained generations (snapshots, local versions, the trash) count against the vault quota: the deduplicated bytes of the
    // blobs that are not a live file's current generation (from recovery_blob, no walk; cached briefly by the store).
    // A blob linked from a live backing file shares its inode, which getVaultSize already counts. The store is outside
    // backingVaultRoot, so getVaultSize never sees it. Without a quota the filesystem's free space already reflects
    // them.
    uintmax_t Engine::getRecoverySize() const {
        if (!vault || vault->id == 0) return 0;
        try {
            return recovery::store::chargedBytes(vault->id);
        } catch (const std::exception &e) {
            log::Registry::storage()->debug("[StorageEngine] Recovery store size of vault {} unavailable: {}", vault->id,
                                            e.what());
            return 0;
        }
    }

    void Engine::purgeDerivedArtifacts(const unsigned int fileId) const {
        if (fileId == 0) return;
        try {
            preview::cache::Store::purgeFile(std::const_pointer_cast<Engine>(shared_from_this()), fileId);
        } catch (const std::exception &e) {
            log::Registry::storage()->warn("[StorageEngine] Failed to purge derived artifacts of file {}: {}", fileId,
                                           e.what());
        }
    }

    void Engine::mkdir(const fs::path &relPath, const std::shared_ptr<rbac::identities::User>& user) {
        if (const auto err = Filesystem::mkdir({
                .path = vaultPathToFusePath(relPath),
                .engine = shared_from_this(),
                .user = user
            }); err)
            throw std::runtime_error("Failed to create directory: " + relPath.string());
    }

    namespace {
        // Why a copy, a move or a rename was refused, for whoever asked and for the record of the operation. `done`: "copied", "moved".
        std::string transferRefusal(const int error, const std::string& done) {
            switch (error) {
            case ENOENT: return "the source or the destination folder does not exist";
            case EEXIST: return "the destination already exists";
            case EXDEV: return "files cannot be " + done + " between vaults";
            case EINVAL: return "a folder cannot be " + done + " into itself" +
                                (done == "copied" ? ", and a symlink in it may not point outside the vault" : "");
            case ENOSPC: return "not enough space left in the vault's quota or on this server's disk";
            case ENODATA: return "a file's content is not stored locally and could not be fetched (an "
                                 "archived object needs a restore first)";
            default: return std::strerror(error);
            }
        }
    }

    void Engine::move(const fs::path &from, const fs::path &to, const std::shared_ptr<rbac::identities::User>& user,
                      const std::function<void()> &authorize) {
        if (const auto err = Filesystem::rename(vaultPathToFusePath(from),
                           vaultPathToFusePath(to), user,
                           shared_from_this(), vh::fs::RenameMode::NoReplace, authorize); err)
            throw diag::Error(diag::reasonOfTransfer(-err), "Failed to move " + from.string() + " to " + to.string() + ": " + transferRefusal(-err, "moved"));
    }

    void Engine::rename(const fs::path &from, const fs::path &to, const std::shared_ptr<rbac::identities::User>& user,
                        const std::function<void()> &authorize) {
        if (const auto err = Filesystem::rename(vaultPathToFusePath(from),
                           vaultPathToFusePath(to), user,
                           shared_from_this(), vh::fs::RenameMode::NoReplace, authorize); err)
            throw diag::Error(diag::reasonOfTransfer(-err), "Failed to rename " + from.string() + " to " + to.string() + ": " + transferRefusal(-err, "moved"));
    }

    void Engine::copy(const fs::path &from, const fs::path &to, const unsigned int userId,
                      const std::function<void(const std::vector<std::shared_ptr<vh::fs::model::Entry>> &,
                                               const fs::path &)> &authorize,
                      const bool checkOnly) {
        const auto err = Filesystem::copy({
            .from = vaultPathToFusePath(from),
            .to = vaultPathToFusePath(to),
            .userId = userId,
            .engine = shared_from_this(),
            .authorize = authorize
        }, checkOnly);
        if (!err) return;

        throw CopyFailed(-err, "Failed to copy " + from.string() + " to " + to.string() + ": " + transferRefusal(-err, "copied"));
    }

    void Engine::remove(const fs::path &rel_path, const unsigned int userId,
                        const std::function<void()> &authorize, const bool byProgram) const {
        Filesystem::remove(vaultPathToFusePath(rel_path), userId, authorize, byProgram);
    }

    void Engine::removeLocally(const fs::path &rel_path) const { takeAwayLocally(rel_path, TakeAs::Sync); }

    void Engine::trashAsElsewhere(const fs::path &rel_path) const { takeAwayLocally(rel_path, TakeAs::Elsewhere); }

    bool Engine::removeLocally(const fs::path &rel_path, const std::string &sourceId) const {
        return takeAwayLocally(rel_path, TakeAs::Sync, sourceId);
    }

    void Engine::discardLocally(const fs::path &rel_path) const { takeAwayLocally(rel_path, TakeAs::PastTheTrash); }

    bool Engine::takeAwayLocally(const fs::path &rel_path, const TakeAs as,
                                 const std::optional<std::string> &sourceId) const {
        const auto path = rel_path.string().front() != '/' ? fs::path("/" / rel_path) : rel_path;
        const auto found = db::query::fs::File::getFileByPath(vault->id, path);
        if (!found) return false;
        {
            // Under the file's content lock with the row re-read (a seal or overwrite may have renamed new bytes over
            // the backing file since): the generation linked is the one the row describes. The backing file and the
            // cache entry go under the lock, so a seal that waited for it finds nothing to write back to.
            std::scoped_lock contentLock(Filesystem::contentWriteMutex(found->id));
            const auto file = db::query::fs::File::getFileById(found->id);
            if (!file || (sourceId && (file->path != path || generationOf(*file).sourceId() != *sourceId))) return false;
            // A sync DeleteLocal (the object went upstream): local versioning keeps the local copy's last generation.
            // The provider removed it, so it is not upstream backlog.
            auto kept = vh::recovery::local::versions::retain(*this, *file, vh::recovery::local::Reason::Delete,
                                                              {.actor = std::nullopt, .upstream = false});
            std::optional<vh::trash::Hold> hold;
            if (as != TakeAs::PastTheTrash)
                hold.emplace(vh::trash::Hold::stage(*this, *file, {.cause = as == TakeAs::Sync ? "sync" : "deleted",
                                                                   .elsewhere = as == TakeAs::Elsewhere}));
            vh::db::Transactions::exec("Engine::removeLocally", [&](pqxx::work& txn) {
                kept.attach(txn);
                if (hold) hold->trash(txn, vault->owner_id);
                else db::query::fs::File::deleteFile(txn, vault->owner_id, file);
            });
            kept.committed();
            if (hold) hold->committed();
            if (const auto& cache = runtime::Deps::get().fsCache) cache->evictId(file->id);
            // The file's own backing path (alias layout), not BACKING_VAULT_ROOT/<vault path>: nothing is stored there.
            std::error_code ec;
            fs::remove(file->backing_path, ec);
        }
        purgeDerivedArtifacts(found->id);
        if (const auto& cache = runtime::Deps::get().fsCache)
            if (found->parent_id) cache->refreshDirStats(*found->parent_id);
        return true;
    }

    void Engine::removeLocally(const std::shared_ptr<file::Trashed> &f) const {
        namespace fs = std::filesystem;

        fs::path absPath = f->backing_path;
        if (absPath.is_relative()) absPath = paths->absPath(absPath, PathType::BACKING_ROOT);

        // Remove the file if present. Only the file: the folder it was in still exists in the vault (#168), so its
        // backing directory stays too. (A walk-up removing "now-empty" parents lived here; it compared backing paths
        // against the FUSE vault root, so it never removed anything, and it must not.)
        std::error_code ec;
        fs::remove(absPath, ec); // ignore errors; file may not exist

        // Derived artifacts were dropped when the file was trashed (its file id ended there); the startup sweep
        // collects anything an interrupted trash left behind.
    }

    std::filesystem::path Engine::vaultPathToFusePath(const std::filesystem::path &vPath) const {
        return paths->absRelToAbsRel(vPath, PathType::VAULT_ROOT, PathType::FUSE_ROOT);
    }

    std::filesystem::path Engine::fusePathToVaultPath(const std::filesystem::path &fPath) const {
        return paths->absRelToAbsRel(fPath, PathType::FUSE_ROOT, PathType::VAULT_ROOT);
    }
}
