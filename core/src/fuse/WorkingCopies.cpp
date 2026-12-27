#include "fuse/WorkingCopies.hpp"
#include "fs/Filesystem.hpp"
#include "storage/CloudEngine.hpp"

#include "crypto/util/hash.hpp"
#include "db/query/fs/File.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "fs/ops/file.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "mirror/Contents.hpp"
#include "mirror/submit/Local.hpp"
#include "storage/PlaintextReader.hpp"
#include "platform/Durable.hpp"
#include "runtime/Deps.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/Content.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/LocalSpace.hpp"
#include "vault/model/Vault.hpp"
#include "db/Transactions.hpp"
#include "recovery/local/Versions.hpp"
#include "trash/Room.hpp"

#include <paths.h>

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <ctime>
#include <algorithm>
#include <array>
#include <vector>
#include <system_error>

namespace vh::fuse {

namespace {

[[noreturn]] void throwErrno(const char* what) {
    throw std::system_error(errno, std::generic_category(), what);
}

// Creates an empty file only the daemon can read; fails if the name is taken.
void createPrivateFile(const std::filesystem::path& path) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throwErrno("create working copy");
    ::close(fd);
}

void fsyncPath(const std::filesystem::path& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) throwErrno("open sealed file");
    const int rc = platform::durable::sync(fd);
    const int err = errno;
    ::close(fd);
    if (rc < 0) {
        errno = err;
        throwErrno("fsync sealed file");
    }
}

std::shared_ptr<storage::Engine> engineFor(const fs::model::File& file) {
    if (!file.vault_id) throw std::runtime_error("File has no vault: " + file.path.string());
    auto engine = runtime::Deps::get().storageManager->getEngine(static_cast<unsigned int>(*file.vault_id));
    if (!engine || !engine->encryptionManager)
        throw std::runtime_error("No encryption manager for vault " + std::to_string(*file.vault_id));
    return engine;
}

std::filesystem::path scratchPathFor(const std::filesystem::path& root, const uint64_t ino) {
    return root / (std::to_string(ino) + "-" + fs::ops::generate_random_suffix(12) + ".scratch");
}

std::size_t removeRegularFiles(const std::filesystem::path& dir, const char* what) {
    std::size_t removed = 0;
    std::error_code ec;
    for (const auto& item : std::filesystem::directory_iterator(dir, ec)) {
        std::error_code type;
        if (!item.is_regular_file(type)) continue;
        std::error_code rm;
        if (std::filesystem::remove(item.path(), rm)) ++removed;
        else if (rm) log::Registry::fuse()->warn("[WorkingCopies] Could not remove a {}: {}", what, rm.message());
    }
    return removed;
}

std::size_t countRegularFiles(const std::filesystem::path& dir) {
    std::size_t n = 0;
    std::error_code ec;
    for (const auto& item : std::filesystem::directory_iterator(dir, ec)) {
        std::error_code type;
        if (item.is_regular_file(type)) ++n;
    }
    return n;
}

// "<stem> (unsaved changes YYYY-MM-DD HHMMSS)<ext>": where a restored copy goes when its old name is taken.
std::string unsavedName(const std::filesystem::path& name) {
    std::array<char, 32> stamp{};
    const auto now = std::time(nullptr);
    std::tm tm{};
    ::localtime_r(&now, &tm);
    std::strftime(stamp.data(), stamp.size(), "%Y-%m-%d %H%M%S", &tm);
    return name.stem().string() + " (unsaved changes " + stamp.data() + ")" + name.extension().string();
}

WorkingCopyHooks runtimeHooks() {
    return {
        .materialize = [](const fs::model::File& file, crypto::ScratchFile& to) {
            const fs::model::File* source = &file;
            std::shared_ptr<fs::model::File> hydrated;
            // A mirror's file whose contents have not arrived (design/peers/mirror.md "Contents"): fetched from the
            // vault's core first, waiting at most mirror::contents::kOpenWait. Otherwise NotReceived, a system_error
            // whose errno is the open's: ENOLINK (the link is down), ETIMEDOUT (still coming), ENODATA (failed).
            // Only mirror::contents::mountWaitCap() opens wait at once (the FUSE pool serves every vault); the
            // others get ETIMEDOUT at once while their fetch goes on.
            if (file.size_bytes > 0)
                (void)vh::mirror::contents::awaitIfPending(file, vh::mirror::contents::kOpenWait,
                                                           vh::mirror::contents::Opener::Mount);
            const auto engine = engineFor(file);
            vault::local_space::noteUse(*engine, file);
            const auto sink = [&to](const std::span<const uint8_t> chunk) { to.append(chunk); };
            if (file.size_bytes > 0 && !file.encryption_iv.empty() && std::filesystem::exists(file.backing_path)) {
                try {
                    engine->encryptionManager->decryptFileTo(file.backing_path, sink, file.encryption_iv,
                                                             file.encrypted_with_key_version);
                    return;
                } catch (const std::exception&) {
                    // Freed between the two (vault/LocalSpace.hpp): fetched below.
                    if (to.size() > 0 || std::filesystem::exists(file.backing_path)) throw;
                }
            }
            if (!std::filesystem::exists(file.backing_path)) {
                if (file.size_bytes == 0) return;
                // An index-only cloud file (Cache strategy): its bytes live in the bucket. Fetch them (price-gated,
                // verified, kept as local ciphertext) instead of presenting an empty file, whose first write would be
                // sealed over the real content.
                const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(engine);
                if (!cloud) throw std::runtime_error("Backing bytes are missing for " + file.path.string());
                hydrated = cloud->hydrate(std::make_shared<fs::model::File>(file));
                if (!hydrated || !std::filesystem::exists(hydrated->backing_path))
                    throw std::runtime_error("Remote content is unavailable for " + file.path.string());
                source = hydrated.get();
            }
            if (std::filesystem::file_size(source->backing_path) == 0) return;
            if (source->encryption_iv.empty()) {
                fs::forEachChunk(fs::sourceOf(source->backing_path), sink);
                return;
            }
            engineFor(*source)->encryptionManager->decryptFileTo(
                source->backing_path, sink, source->encryption_iv, source->encrypted_with_key_version);
        },
        .seal = [](const fs::PlaintextSource& from, const std::filesystem::path& to,
                   const std::shared_ptr<fs::model::File>& staged) {
            const auto engine = engineFor(*staged);
            vh::trash::makeRoomOnDisk(*engine, vault::content::newSealedSize(from.size));
            engine->encryptionManager->encryptToFile(from, to, staged);
        },
        .current = [](const uint64_t ino) -> std::shared_ptr<fs::model::File> {
            const auto entry = runtime::Deps::get().fsCache->getEntry(static_cast<vh::fs::Inode>(ino));
            if (!entry || entry->isDirectory() || entry->isSymlink()) return nullptr;
            return std::static_pointer_cast<fs::model::File>(entry);
        },
        .commit = [](const WorkingCopyHooks::Commit& c) {
            // Local versioning keeps the generation the seal replaces, in the row's transaction (truncate: the copy
            // was emptied, e.g. O_TRUNC, or is empty now).
            const auto reason = c.truncated || c.staged->size_bytes == 0 ? recovery::local::Reason::Truncate
                                                                          : recovery::local::Reason::Overwrite;
            const auto actor = c.staged->last_modified_by
                ? std::make_optional(static_cast<uint32_t>(*c.staged->last_modified_by)) : std::nullopt;
            auto kept = recovery::local::versions::retain(*engineFor(c.prior), c.prior, reason,
                                                          {.actor = actor, .next = c.staged->facts});
            db::Transactions::exec("WorkingCopies::seal", [&](pqxx::work& txn) {
                kept.attach(txn);
                db::query::fs::File::updateFile(txn, c.staged);
            });
            kept.committed();
        },
        .saved = [](const std::shared_ptr<fs::model::File>& file) {
            const auto& cache = runtime::Deps::get().fsCache;
            cache->updateEntry(file);
            if (file->parent_id) cache->refreshDirStats(static_cast<unsigned int>(*file->parent_id));
        },
        .lock = [](const uint32_t fileId) { return std::unique_lock(fs::Filesystem::contentWriteMutex(fileId)); },
        .recover = [](const fs::model::File& last, const fs::PlaintextSource& content,
                      const std::optional<int32_t> writer) {
            const auto engine = engineFor(last);
            // Recreating the file is a new write by its last writer, authorized as one (#328 review): the account as
            // it is now, Touch to recreate a missing folder and Write at the new file's path. A writer who lost the
            // right meanwhile (or no longer exists) gets nothing written; the changes stay unsaved and the loss is
            // counted at shutdown like any other unsaved copy.
            const auto user = writer ? identities::manager().user(static_cast<uint32_t>(*writer)) : nullptr;
            if (!user) throw std::runtime_error("its last writer is not an account any more");
            const auto allowed = [&](const std::filesystem::path& fusePath, const rbac::permission::vault::FilesystemAction action) {
                return rbac::resolver::Vault::has<rbac::permission::vault::FilesystemAction>(
                    {.user = user, .permission = action, .vault_id = engine->vault->id, .path = fusePath});
            };
            const auto parent = last.fuse_path.parent_path();
            const auto& cache = runtime::Deps::get().fsCache;
            if (!cache->entryExists(parent) && !allowed(parent, rbac::permission::vault::FilesystemAction::Touch))
                throw std::runtime_error("its last writer may not recreate the folder it was in");
            if (fs::Filesystem::mkdir({.path = parent, .engine = engine, .user = user}) != 0)
                throw std::runtime_error("cannot create the folder it was in");
            for (const auto& name : {last.name, unsavedName(last.name)}) {
                const auto fusePath = parent / name;
                if (cache->entryExists(fusePath)) continue;
                if (!allowed(fusePath, rbac::permission::vault::FilesystemAction::Write))
                    throw std::runtime_error("its last writer may not create files there any more");
                const auto created = fs::Filesystem::createFile({.path = last.path.parent_path() / name,
                                                                 .fuse_path = fusePath, .source = content,
                                                                 .engine = engine, .user = user, .accepted = true});
                if (!created) throw std::runtime_error("the file could not be created");
                log::Registry::fuse()->warn("[WorkingCopies] Inode {} was deleted while it had unsaved changes; they "
                                            "were saved as a new file in vault {}", last.inode.value_or(0),
                                            engine->vault->id);
                return;
            }
            throw std::runtime_error("its name and the fallback name are both taken");
        },
        .stream = [](const fs::model::File& file) -> std::unique_ptr<storage::PlaintextReader> {
            // Only a format that authenticates ranges is read in place. A file older than VHF1 (one AES-256-GCM
            // message, or plaintext left by an old build) keeps the working copy: vouching for any byte of it takes
            // the whole file anyway, and the copy's close is what seals legacy plaintext.
            if (file.size_bytes > 0 && !vault::content::isVhf1(file.encryption_iv)) return nullptr;
            // A row that says "empty" over bytes that are there (left by an old build, until the vault's first sync
            // pass repairs the row): the working copy reads what is on the disk, as it always did.
            if (file.size_bytes == 0) {
                std::error_code ec;
                if (const auto onDisk = std::filesystem::file_size(file.backing_path, ec); !ec && onDisk > 0)
                    return nullptr;
            }
            // A mirror's file whose contents have not arrived: as materialize, with the open's errno.
            if (file.size_bytes > 0)
                (void)vh::mirror::contents::awaitIfPending(file, vh::mirror::contents::kOpenWait,
                                                           vh::mirror::contents::Opener::Mount);
            // A file that isn't on this disk is fetched whole first, as materialize does it (price-gated, verified,
            // kept as local ciphertext; an archived object is ContentArchived). Strict: should the fetch bring a
            // generation in the old format, nothing of it is released before the whole message is verified.
            return engineFor(file)->openPlaintextReader(
                std::make_shared<fs::model::File>(file),
                {.integrity = storage::IntegrityPolicy::Strict, .remote = storage::RemoteFetchPolicy::Hydrate});
        },
        .emptying = [](const fs::model::File& file, const uint64_t bytes) {
            // What it holds now is the best guess at what it will hold.
            const auto needed = vault::content::newSealedSize(bytes);
            if (storage::disk::fits(needed)) return;
            vh::trash::makeRoomOnDisk(*engineFor(file), needed);
            storage::disk::require(needed);
        },
    };
}

// Whether a failed open of a stream is one a writer replacing the file at that moment can cause: the bytes then fail
// the entry's check, or a download finds the row moved on. An archived object, a refused download and a mirror's
// contents still on their way are none of that, and are answered at once.
bool replacementMayExplain(const std::exception& failure) {
    if (dynamic_cast<const storage::IntegrityError*>(&failure)) return true;
    if (dynamic_cast<const storage::ContentArchived*>(&failure)) return false;
    if (dynamic_cast<const storage::FetchRefused*>(&failure)) return false;
    return dynamic_cast<const storage::ContentUnavailable*>(&failure) != nullptr;
}

// The working copy a handle reads and writes: its own, or the one its stream joined.
std::shared_ptr<WorkingCopy> copyOf(const WorkingCopies::Handle& handle) {
    if (handle.copy) return handle.copy;
    if (handle.stream && handle.stream->joined.load(std::memory_order_acquire)) return handle.stream->copy;
    return nullptr;
}

}

WorkingCopies::WorkingCopies(std::filesystem::path root, WorkingCopyHooks hooks)
    : root_(std::move(root)), hooks_(std::move(hooks)) {
    std::filesystem::create_directories(root_);
    std::filesystem::permissions(root_, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
}

WorkingCopies::~WorkingCopies() { stopRetrying(); }

WorkingCopies& WorkingCopies::instance() {
    static WorkingCopies copies(paths::getBackingPath() / ".fuse-working", runtimeHooks());
    return copies;
}

WorkingCopyHooks WorkingCopies::daemonHooks() { return runtimeHooks(); }

WorkingCopies::StaleSweep WorkingCopies::clearStale() const {
    StaleSweep sweep;
    sweep.removed = removeRegularFiles(root_, "stale working copy");
    sweep.unsavedLost = removeRegularFiles(root_ / "unsaved", "stale unsaved working copy");
    sweep.removed += sweep.unsavedLost;
    if (sweep.unsavedLost > 0)
        log::Registry::fuse()->error(
            "[WorkingCopies] {} file(s) had changes the previous run could not write back to their vaults. They were "
            "encrypted under that run's in-memory key, which ended with it, so they can't be recovered and were "
            "deleted.", sweep.unsavedLost);
    else if (sweep.removed > 0)
        log::Registry::fuse()->info("[WorkingCopies] Deleted {} working copies left by the previous run", sweep.removed);

    // Versions before #328 kept plaintext copies in <backing>/.fuse-plaintext. Its stale copies go; what it kept in
    // unsaved/ is the operator's to recover, so it stays until they delete it.
    const auto legacy = root_.parent_path() / kLegacyDirName;
    std::error_code ec;
    if (std::filesystem::is_directory(legacy, ec)) {
        (void)removeRegularFiles(legacy, "stale plaintext working copy");
        sweep.legacyPlaintextKept = countRegularFiles(legacy / "unsaved");
        if (sweep.legacyPlaintextKept > 0) {
            log::Registry::fuse()->warn(
                "[WorkingCopies] {} plaintext file(s) that an older version could not save are still in {}/unsaved. "
                "Recover what you need from them, then delete them.", sweep.legacyPlaintextKept, legacy.string());
        } else {
            std::filesystem::remove(legacy / "unsaved", ec);
            std::filesystem::remove(legacy, ec);
        }
    }
    return sweep;
}

void WorkingCopies::materialize(WorkingCopy& copy) const {
    hooks_.materialize(*copy.opened, *copy.file);
    copy.file->flush();  // the cached tail block's memory is better spent elsewhere for a copy that may only be read
    // A file stored in plaintext by an older build gets encrypted the next time this copy is sealed.
    if (copy.opened->encryption_iv.empty() && copy.file->size() > 0) copy.dirty = true;
    copy.ready = true;
}

std::shared_ptr<ReadStream> WorkingCopies::openStream(const uint64_t ino, const std::shared_ptr<fs::model::File>& file,
                                                      std::shared_ptr<WorkingCopy>& joined) {
    const auto stream = std::make_shared<ReadStream>();
    stream->ino = ino;
    // The entry as it is now. A seal updates the live entry in place, under the registry mutex (seal): a copy taken
    // under it is never half of one.
    std::shared_ptr<fs::model::File> entry;
    {
        std::scoped_lock lock(mutex_);
        // A working copy the streams have joined (open for writing, or unsaved): this handle shares it too.
        if (const auto it = copies_.find(ino); it != copies_.end() && it->second->live) {
            joined = it->second;
            ++joined->refs;
            return nullptr;
        }
        entry = std::make_shared<fs::model::File>(*file);
        // Registered before the reader opens: a copy that becomes ready meanwhile takes this stream along.
        streams_[ino].push_back(stream);
    }
    stream->fileId = entry->id;
    stream->path = entry->fuse_path;

    const auto asked = storage::generationOf(*entry).sourceId();
    std::unique_ptr<storage::PlaintextReader> reader;
    try {
        try {
            reader = hooks_.stream(*entry);
        } catch (const std::exception& failure) {
            // A writer may have replaced the file while it was being opened: each records the row, renames or unlinks
            // the bytes, then updates the entry, so for a moment the entry is behind the bytes. If it names another
            // version now, or does within kReplacedWait, that version is opened instead, once; otherwise the failure
            // stands (damage, or whatever else it says).
            // No lock is taken to find out. The file's content lock is held for the whole of an overwrite, and an
            // HTTP upload's overwrite reads its staged bytes back through this mount: a FUSE worker waiting for that
            // lock could be the worker the upload needs, and neither would ever finish.
            const auto wait = replacementMayExplain(failure) ? std::chrono::milliseconds(kReplacedWait)
                                                             : std::chrono::milliseconds::zero();
            const auto now = replacedSince(ino, asked, wait);
            if (!now) throw;
            reader = hooks_.stream(*now);
        }
    } catch (...) {
        dropStream(stream, joined);
        if (joined) {
            Handle taken{std::move(joined), O_RDONLY, nullptr};
            joined.reset();
            try {
                release(taken);
            } catch (const std::exception& e) {
                log::Registry::fuse()->warn("[WorkingCopies] Inode {}: {}", ino, e.what());
            }
        }
        throw;
    }
    if (!reader) {
        dropStream(stream, joined);
        return nullptr;
    }
    {
        // From here on only a working copy of this version takes the stream along (adoptStreams). One that took it
        // while it was being opened keeps it: it has served nothing yet.
        std::scoped_lock lock(mutex_);
        if (!stream->joined.load(std::memory_order_acquire)) stream->generation = reader->generation().sourceId();
    }
    std::scoped_lock lock(stream->mutex);
    stream->reader = std::move(reader);
    return stream;
}

std::shared_ptr<fs::model::File> WorkingCopies::replacedSince(const uint64_t ino, const std::string& asked,
                                                              const std::chrono::milliseconds wait) const {
    if (!hooks_.current) return nullptr;
    const auto deadline = std::chrono::steady_clock::now() + wait;
    for (;;) {
        const auto live = hooks_.current(ino);
        if (!live) return nullptr;
        {
            std::scoped_lock lock(mutex_);  // against a seal's update of the entry, as in openStream
            if (storage::generationOf(*live).sourceId() != asked) return std::make_shared<fs::model::File>(*live);
        }
        if (std::chrono::steady_clock::now() >= deadline) return nullptr;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

void WorkingCopies::dropStream(const std::shared_ptr<ReadStream>& stream, std::shared_ptr<WorkingCopy>& joined) {
    std::scoped_lock lock(mutex_);
    if (stream->joined.load(std::memory_order_acquire)) {
        joined = stream->copy;  // the reference adoptStreams took for it is the caller's now
        return;
    }
    const auto it = streams_.find(stream->ino);
    if (it == streams_.end()) return;
    std::erase(it->second, stream);
    if (it->second.empty()) streams_.erase(it);
}

void WorkingCopies::adoptStreams(const std::shared_ptr<WorkingCopy>& copy) {
    std::scoped_lock lock(mutex_);
    copy->live = true;
    const auto it = streams_.find(copy->ino);
    if (it == streams_.end()) return;
    std::erase_if(it->second, [&](const std::shared_ptr<ReadStream>& stream) {
        // A stream that reads another version than the copy was made from (the file was replaced after it opened)
        // stays on that version, to its end. One still being opened has served nothing and reads the copy.
        if (!stream->generation.empty() && stream->generation != copy->source) return false;
        stream->copy = copy;
        ++copy->refs;
        stream->joined.store(true, std::memory_order_release);
        return true;
    });
    if (it->second.empty()) streams_.erase(it);
}

WorkingCopies::Handle WorkingCopies::open(const uint64_t ino, const std::shared_ptr<fs::model::File>& file,
                                          const int flags, const std::optional<int32_t> userId) {
    if (!file) throw std::system_error(ENOENT, std::generic_category(), "open working copy");
    const int access = flags & O_ACCMODE;

    // Reading only (O_TRUNC changes nothing on a read-only open, see below): the sealed bytes in place, unless the
    // inode has a working copy or the file can't be served that way.
    std::shared_ptr<WorkingCopy> copy;
    if (access == O_RDONLY && hooks_.stream)
        if (auto stream = openStream(ino, file, copy)) return {nullptr, access, std::move(stream)};

    if (!copy) {
        std::scoped_lock lock(mutex_);
        auto& slot = copies_[ino];
        if (!slot) {
            slot = std::make_shared<WorkingCopy>();
            slot->ino = ino;
            slot->opened = file;
        }
        copy = slot;
        ++copy->refs;
    }

    try {
        std::scoped_lock lock(copy->mutex);
        const bool truncating = (flags & O_TRUNC) && access != O_RDONLY;
        if (truncating) {
            requireRoomToEmpty(*copy);
            copy->refused.reset();
        }
        if (!copy->ready) {
            copy->source = storage::generationOf(*copy->opened).sourceId();
            copy->file = std::make_unique<crypto::ScratchFile>(scratchPathFor(root_, ino));
            if (truncating) {
                // The content is about to be discarded: don't decrypt (or, for a remote-only file, download) it.
                copy->ready = true;
                copy->dirty = true;
                copy->truncated = true;
            } else {
                materialize(*copy);
            }
        }

        if (truncating && copy->file->size() > 0) {
            copy->file->truncate(0);
            copy->dirty = true;
            copy->truncated = true;
        }
        if (userId && (access != O_RDONLY || truncating)) copy->lastWriter = userId;

        // The copy is what the inode's handles read from now on: the read streams of its version join it here, all
        // at once.
        adoptStreams(copy);
        return {copy, access | (flags & O_APPEND), nullptr};
    } catch (...) {
        std::scoped_lock lock(mutex_);
        if (--copy->refs == 0 && !copy->unsaved) {
            if (const auto it = copies_.find(ino); it != copies_.end() && it->second == copy) copies_.erase(it);
        }
        throw;
    }
}

ssize_t WorkingCopies::read(const Handle& handle, char* buf, const size_t size, const off_t off) const {
    if (handle.flags < 0 || (handle.flags & O_ACCMODE) == O_WRONLY)
        throw std::system_error(EBADF, std::generic_category(), "read working copy");
    if (off < 0) throw std::system_error(EINVAL, std::generic_category(), "read working copy");
    const std::span<uint8_t> out{reinterpret_cast<uint8_t*>(buf), size};
    auto* copy = handle.copy.get();
    if (const auto& stream = handle.stream) {
        std::unique_lock lock(stream->mutex);
        if (!stream->joined.load(std::memory_order_acquire)) {
            if (!stream->reader) throw std::system_error(EBADF, std::generic_category(), "read stream");
            try {
                return static_cast<ssize_t>(stream->reader->read(static_cast<uint64_t>(off), out));
            } catch (const std::exception& e) {
                // The caller gets the errno (EIO for bytes that fail authentication) and nothing of the read. Said
                // once per open file: a player retries the read many times.
                if (!stream->failed.exchange(true))
                    log::Registry::fuse()->error("[WorkingCopies] A read of {} at offset {} failed and returned nothing: {}",
                                                 log::file(stream->fileId, stream->path), off, e.what());
                throw;
            }
        }
        // A working copy took over: the sealed bytes, and the key they were opened with, are not needed any more.
        stream->reader.reset();
        copy = stream->copy.get();
    }
    if (!copy) throw std::system_error(EBADF, std::generic_category(), "read working copy");
    return static_cast<ssize_t>(copy->file->read(static_cast<uint64_t>(off), out));
}

ssize_t WorkingCopies::write(const Handle& handle, const char* buf, const size_t size, const off_t off,
                             const std::optional<int32_t> userId) const {
    if (handle.flags < 0 || (handle.flags & O_ACCMODE) == O_RDONLY)
        throw std::system_error(EBADF, std::generic_category(), "write working copy");
    if (off < 0) throw std::system_error(EINVAL, std::generic_category(), "write working copy");
    if (!handle.copy) throw std::system_error(EBADF, std::generic_category(), "write working copy");
    std::scoped_lock lock(handle.copy->mutex);
    auto& file = *handle.copy->file;
    // O_APPEND writes at the end whatever the offset, as pwrite(2) on an O_APPEND descriptor does on Linux.
    const auto at = (handle.flags & O_APPEND) ? file.size() : static_cast<uint64_t>(off);
    file.write(at, {reinterpret_cast<const uint8_t*>(buf), size});
    handle.copy->dirty = true;
    if (auto& refused = handle.copy->refused; refused && at <= refused->at && refused->at < at + size) refused.reset();
    if (userId) handle.copy->lastWriter = userId;
    return static_cast<ssize_t>(size);
}

void WorkingCopies::truncate(const Handle& handle, const off_t size, const std::optional<int32_t> userId) const {
    if (size < 0) throw std::system_error(EINVAL, std::generic_category(), "truncate working copy");
    if (!handle.copy) throw std::system_error(EBADF, std::generic_category(), "truncate working copy");
    std::scoped_lock lock(handle.copy->mutex);
    if (size == 0) requireRoomToEmpty(*handle.copy);
    handle.copy->file->truncate(static_cast<uint64_t>(size));
    handle.copy->dirty = true;
    if (size == 0) {
        handle.copy->truncated = true;
        handle.copy->refused.reset();
    }
    if (userId) handle.copy->lastWriter = userId;
}

void WorkingCopies::writeRefused(const Handle& handle, const off_t off, const int error) const {
    if (!handle.copy || off < 0 || handle.flags < 0 || (handle.flags & O_ACCMODE) == O_RDONLY) return;
    std::scoped_lock lock(handle.copy->mutex);
    auto& refused = handle.copy->refused;
    const auto at = (handle.flags & O_APPEND) ? handle.copy->file->size() : static_cast<uint64_t>(off);
    if (!refused || at < refused->at) refused = WorkingCopy::Refused{.at = at, .error = error};
}

bool WorkingCopies::isFailedSave(const WorkingCopy& copy) const {
    if (!copy.dirty || !copy.truncated || !copy.refused) return false;
    const auto entry = hooks_.current(copy.ino);
    return entry && entry->size_bytes > 0;
}

void WorkingCopies::requireRoomToEmpty(const WorkingCopy& copy) const {
    const uint64_t bytes = copy.ready ? copy.file->size() : copy.opened->size_bytes;
    if (bytes && hooks_.emptying) hooks_.emptying(*copy.opened, bytes);
}

void WorkingCopies::updateLiveEntry(fs::model::File& live, const fs::model::File& stored) const {
    // A read stream being opened copies the entry under the registry mutex (openStream): it never sees half of this.
    std::scoped_lock registry(mutex_);
    live.encryption_iv = stored.encryption_iv;
    live.encrypted_with_key_version = stored.encrypted_with_key_version;
    live.size_bytes = stored.size_bytes;
    live.content_hash = stored.content_hash;
    live.mime_type = stored.mime_type;
    live.last_modified_by = stored.last_modified_by;
    live.updated_at = stored.updated_at;
}

void WorkingCopies::seal(WorkingCopy& copy) const {
    if (!copy.dirty) return;

    const auto entry = hooks_.current(copy.ino);
    if (!entry) {
        if (copy.unsaved) {
            // Deleted after its save failed: the changes become a new file where it was (or stay unsaved).
            const auto& last = copy.lastSeen ? copy.lastSeen : copy.opened;
            if (!hooks_.recover) throw std::runtime_error("The file was deleted; there is nowhere to write it back");
            hooks_.recover(*last, fs::sourceOf(*copy.file), copy.lastWriter);
            markSaved(copy);
            return;
        }
        // Deleted while open: there is nothing left to write back to.
        copy.dirty = false;
        return;
    }
    copy.lastSeen = entry;

    // A vault held here as another server's copy (design/peers/mirror.md "A change made on the mirror", "What strict
    // mode cannot refuse"): while it is Live the seal is a pending change (applied here, its sealed bytes kept, submitted
    // to the core); a copy that was open for writing when the link dropped is sealed and kept as pending all the same,
    // and submitted when the link returns. In any other read-only state nothing is sealed over the core's content: the
    // seal is refused and the copy is kept unsaved like any failed seal (the background retry holds it while the vault
    // is read-only).
    // An HTTP upload's staging file is this server's scratch there (vh::fs::isUploadStagingName): sealed past the
    // backstop with no pending row, never submitted; its commit's write is the change.
    std::optional<vh::mirror::submit::Local> pending;
    std::optional<vh::mirror::submit::Scratch> scratch;
    if (entry->vault_id && vh::fs::isUploadStagingName(entry->name)) {
        scratch.emplace(static_cast<uint32_t>(*entry->vault_id));
    } else if (entry->vault_id) {
        const auto vaultId = static_cast<uint32_t>(*entry->vault_id);
        const auto state = vh::mirror::access::state(vaultId);
        const bool takenAsPending =
            vh::mirror::access::held(vaultId) && vh::mirror::access::acceptsLocalChanges() &&
            (state == vh::mirror::access::State::Live ||
             vh::mirror::access::reason(vaultId) == vh::mirror::access::kLinkDown);
        if (takenAsPending) {
            // The change's person: who wrote (or opened it for writing) here, a local account. Never the file's last
            // modifier, which on a mirror may be an account of the core (a remote account names nobody here).
            std::shared_ptr<rbac::identities::User> writer;
            if (copy.lastWriter && *copy.lastWriter > 0)
                if (const auto& ids = runtime::Deps::get().identityManager)
                    writer = ids->user(static_cast<uint32_t>(*copy.lastWriter));
            if (!writer || writer->remote())
                throw std::runtime_error("a change to a mirrored vault needs the local person who made it");
            using FsAction = rbac::permission::vault::FilesystemAction;
            if (!rbac::resolver::Vault::has<FsAction>({.user = writer, .permission = FsAction::Overwrite,
                                                      .vault_id = vaultId, .entry = entry}))
                throw std::runtime_error("the submitting account cannot overwrite this file");
            pending.emplace(writer, vaultId, "write", vh::mirror::submit::Local::Mode::Seal);
            if (pending->active()) {
                pending->on(entry->path, false);
                pending->base(storage::generationOf(*entry).sourceId());
            }
        }
        if (!pending || !pending->active()) vh::mirror::access::requireWritable(vaultId, "a seal through the mount");
    }

    const auto sealIt = [&] {
        // Blobs the version capture frees (keep_last) are unlinked after the content lock is released.
        const recovery::local::versions::DeferBlobFrees deferFrees;
        std::unique_lock<std::mutex> contentLock;
        if (hooks_.lock) contentLock = hooks_.lock(entry->id);

        const auto plainSize = copy.file->size();
        const auto plaintext = fs::sourceOf(*copy.file);
        const auto staged = std::make_shared<fs::model::File>(*entry);
        // The shared content sidecar: overwrites and key rotation use the same name and the same order (sealed bytes,
        // then the row, then the rename), so startup recovery settles any of them the same way.
        const auto sealed = fs::ops::contentSidecarPath(entry->backing_path);

        std::filesystem::create_directories(entry->backing_path.parent_path());
        std::error_code ec;
        std::filesystem::remove(sealed, ec);
        try {
            if (plainSize == 0) {
                createPrivateFile(sealed);
                staged->encryption_iv.clear();
                staged->encrypted_with_key_version = 0;
            } else {
                hooks_.seal(plaintext, sealed, staged);
            }
            fsyncPath(sealed);

            staged->size_bytes = plainSize;
            staged->content_hash = crypto::hash::blake2b(sealed);
            if (plainSize > 0) staged->mime_type = fs::mimeTypeOf(plaintext, entry->path);
            if (copy.lastWriter) staged->last_modified_by = copy.lastWriter;
            staged->updated_at = std::time(nullptr);
            // Row first: a crash after this leaves a promotable sidecar.
            if (hooks_.commit) hooks_.commit({.prior = *entry, .staged = staged, .truncated = copy.truncated});
        } catch (...) {
            std::filesystem::remove(sealed, ec);
            throw;
        }
        std::filesystem::rename(sealed, entry->backing_path);
        fs::ops::fsyncDirectory(entry->backing_path.parent_path());

        updateLiveEntry(*entry, *staged);
        hooks_.saved(entry);
        markSaved(copy);
        if (pending) pending->content(*entry);
    };
    if (pending) pending->run(sealIt);
    else sealIt();
}

void WorkingCopies::markSaved(WorkingCopy& copy) const {
    copy.dirty = false;
    copy.truncated = false;
    copy.refused.reset();
    if (!copy.unsaved) return;
    copy.unsaved = false;
    log::Registry::fuse()->info("[WorkingCopies] Changes to inode {} that could not be saved earlier are now written back",
                                copy.ino);
    // Out of unsaved/ again: a crash from here on loses nothing that wasn't saved.
    try {
        copy.file->rename(scratchPathFor(root_, copy.ino));
    } catch (const std::exception& e) {
        log::Registry::fuse()->warn("[WorkingCopies] Could not move a saved working copy out of unsaved/: {}", e.what());
    }
}

void WorkingCopies::keepUnsaved(WorkingCopy& copy) const {
    if (copy.unsaved) return;
    copy.unsaved = true;
    copy.failedRetries = 0;
    copy.retryAt = std::chrono::steady_clock::now() + kRetryInterval;
    try {
        copy.file->flush();  // no plaintext cache held for as long as it waits
        const auto unsaved = root_ / "unsaved";
        std::filesystem::create_directories(unsaved);
        std::filesystem::permissions(unsaved, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
        copy.file->rename(unsaved / copy.file->path().filename());
    } catch (const std::exception& e) {
        log::Registry::fuse()->warn("[WorkingCopies] Could not move an unsaved working copy to unsaved/: {}", e.what());
    }
    log::Registry::fuse()->error(
        "[WorkingCopies] Could not write changes to inode {} back to its vault. They are kept (encrypted, under a key "
        "held only in memory) and retried in {} s, then less often, and opening the file shows them. If the daemon "
        "stops before a retry succeeds, they are lost.", copy.ino, kRetryInterval.count());
}

void WorkingCopies::persist(const Handle& handle) const {
    const auto copy = copyOf(handle);
    if (!copy) return;  // a read stream: nothing of it is ever written back
    std::scoped_lock lock(copy->mutex);
    if (isFailedSave(*copy))
        throw std::system_error(copy->refused->error, std::generic_category(), "a write of this save failed; the file stays as it was");
    seal(*copy);
}

void WorkingCopies::release(Handle& handle) {
    handle.flags = -1;

    auto copy = std::move(handle.copy);
    handle.copy.reset();
    if (const auto stream = std::move(handle.stream)) {
        handle.stream.reset();
        dropStream(stream, copy);  // joined a working copy: its reference there goes like any handle's, below
        std::scoped_lock lock(stream->mutex);
        stream->reader.reset();
    }
    if (!copy) return;
    bool last = false;
    {
        std::scoped_lock lock(mutex_);
        last = --copy->refs == 0;
    }
    if (!last) return;

    std::exception_ptr failure;
    {
        std::scoped_lock lock(copy->mutex);
        if (isFailedSave(*copy)) {
            std::scoped_lock registry(mutex_);
            if (copy->refs != 0) return;  // reopened a moment ago: that handle's release decides
            if (const auto it = copies_.find(copy->ino); it != copies_.end() && it->second == copy) copies_.erase(it);
            log::Registry::fuse()->warn("[WorkingCopies] A save over inode {} failed on the way ({}): the file stays as it was",
                                        copy->ino, std::generic_category().message(copy->refused->error));
            return;
        }
        try {
            seal(*copy);
        } catch (...) {
            failure = std::current_exception();
            keepUnsaved(*copy);
        }
    }

    std::scoped_lock lock(mutex_);
    if (copy->refs != 0) {
        if (failure) std::rethrow_exception(failure);
        return;  // reopened while sealing: the new handle keeps the copy
    }
    // An unsaved copy stays registered (retried, and reopening the file finds it); a saved one is deleted with the
    // last reference to it.
    if (failure) std::rethrow_exception(failure);
    if (const auto it = copies_.find(copy->ino); it != copies_.end() && it->second == copy) copies_.erase(it);
}

std::size_t WorkingCopies::retryUnsaved(const bool due) {
    std::vector<std::shared_ptr<WorkingCopy>> pending;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [_, copy] : copies_)
            if (copy->refs == 0) pending.push_back(copy);  // nobody holds it: only unsaved copies stay registered
    }

    std::size_t left = 0;
    for (const auto& copy : pending) {
        bool saved = false;
        {
            std::scoped_lock lock(copy->mutex);
            if (!copy->unsaved) continue;
            const auto now = std::chrono::steady_clock::now();
            if (due && now < copy->retryAt) {
                ++left;
                continue;
            }
            try {
                seal(*copy);
                saved = true;
            } catch (const std::exception& e) {
                ++left;
                copy->failedRetries = std::min(copy->failedRetries + 1, 8u);
                copy->retryAt = now + std::min<std::chrono::steady_clock::duration>(
                                          kRetryInterval * (1u << copy->failedRetries), kMaxRetryInterval);
                log::Registry::fuse()->warn("[WorkingCopies] Still can't write back the unsaved changes to inode {}: {}",
                                            copy->ino, e.what());
            }
        }
        if (!saved) continue;
        std::scoped_lock lock(mutex_);
        if (copy->refs == 0)
            if (const auto it = copies_.find(copy->ino); it != copies_.end() && it->second == copy) copies_.erase(it);
    }
    return left;
}

std::size_t WorkingCopies::unsavedCount() const {
    std::vector<std::shared_ptr<WorkingCopy>> copies;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [_, copy] : copies_) copies.push_back(copy);
    }
    std::size_t n = 0;
    for (const auto& copy : copies) {
        std::scoped_lock lock(copy->mutex);
        n += copy->unsaved ? 1 : 0;
    }
    return n;
}

void WorkingCopies::startRetrying() {
    std::scoped_lock lock(retryMutex_);
    if (retrier_.joinable()) return;
    retryStop_ = false;
    retrier_ = std::thread([this] {
        std::unique_lock wait(retryMutex_);
        while (!retryCv_.wait_for(wait, kRetryInterval, [this] { return retryStop_; })) {
            wait.unlock();
            try {
                (void)retryUnsaved(true);
            } catch (const std::exception& e) {
                log::Registry::fuse()->warn("[WorkingCopies] Retrying unsaved changes failed: {}", e.what());
            }
            wait.lock();
        }
    });
}

void WorkingCopies::stopRetrying() {
    std::thread retrier;
    {
        std::scoped_lock lock(retryMutex_);
        retryStop_ = true;
        retrier = std::move(retrier_);
    }
    retryCv_.notify_all();
    if (retrier.joinable()) retrier.join();
}

std::size_t WorkingCopies::shutdown() {
    stopRetrying();
    const auto lost = retryUnsaved();
    if (lost > 0)
        log::Registry::fuse()->error(
            "[WorkingCopies] {} file(s) still have changes that could not be written back to their vaults. They are "
            "lost: their encrypted copies can't be read once the daemon exits.", lost);
    std::scoped_lock lock(mutex_);
    std::erase_if(copies_, [](const auto& item) { return item.second->refs == 0; });
    return lost;
}

bool WorkingCopies::isOpen(const uint64_t ino) const {
    std::scoped_lock lock(mutex_);
    return copies_.contains(ino);
}

bool WorkingCopies::isStreaming(const uint64_t ino) const {
    std::scoped_lock lock(mutex_);
    return streams_.contains(ino);
}

std::size_t WorkingCopies::streamCount() const {
    std::scoped_lock lock(mutex_);
    std::size_t n = 0;
    for (const auto& [_, streams] : streams_) n += streams.size();
    return n;
}

std::optional<uintmax_t> WorkingCopies::openSize(const uint64_t ino) const {
    std::shared_ptr<WorkingCopy> copy;
    {
        std::scoped_lock lock(mutex_);
        const auto it = copies_.find(ino);
        if (it == copies_.end()) return std::nullopt;
        copy = it->second;
    }
    std::scoped_lock lock(copy->mutex);
    if (!copy->ready) return std::nullopt;
    return copy->file->size();
}

}
