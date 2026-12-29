#include "fs/Filesystem.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "storage/DiskSpace.hpp"
#include "storage/Manager.hpp"
#include "storage/Engine.hpp"
#include "storage/CloudEngine.hpp"
#include "vault/model/Vault.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/Symlink.hpp"
#include "fs/model/Path.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/fs/DirectoryTier.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/fs/Symlink.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/Entry.hpp"
#include "vault/EncryptionManager.hpp"
#include "fs/ops/file.hpp"
#include "crypto/util/hash.hpp"
#include "crypto/util/encrypt.hpp"
#include "preview/render/Service.hpp"
#include <array>
#include "storage/PlaintextReader.hpp"
#include "fs/metadata/Magic.hpp"
#include "runtime/Deps.hpp"
#include "db/Transactions.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "db/query/vault/Vault.hpp"
#include "crypto/id/Generator.hpp"
#include "fs/cache/Registry.hpp"
#include "db/encoding/u8.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/identities/Group.hpp"
#include "identities/Manager.hpp"
#include "fuse/WorkingCopies.hpp"
#include "recovery/local/Versions.hpp"
#include "trash/Hold.hpp"
#include "trash/Room.hpp"
#include "vault/Content.hpp"
#include "vault/Facts.hpp"
#include "vault/model/S3Vault.hpp"
#include "db/query/fs/AssignedUid.hpp"
#include "db/query/mirror/Contents.hpp"
#include "db/query/share/Package.hpp"
#include "mirror/access/Access.hpp"
#include "mirror/submit/Local.hpp"

#include <ranges>
#include <set>
#include <string_view>
#include <unordered_map>
#include <fstream>
#include <vector>
#include <algorithm>
#include <cerrno>
#include <exception>
#include <system_error>
#include <ctime>
#include <paths.h>
#include <fmt/format.h>

using namespace vh::storage;
using namespace vh::vault::model;
using namespace vh::db::encoding;
using namespace vh::config;
using namespace vh::crypto;
using namespace vh::fs;
using namespace vh::fs::ops;
using namespace vh::fs::model;
using namespace vh::fs::metadata;

namespace {

bool symlinkStatusExists(const std::filesystem::path& path) {
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    return !ec && status.type() != std::filesystem::file_type::not_found;
}

bool targetEscapesVaultRoot(const std::filesystem::path& linkVaultPath, const std::filesystem::path& target) {
    std::size_t depth = 0;
    for (const auto& part : linkVaultPath.parent_path()) {
        const auto s = part.string();
        if (s.empty() || s == "/" || s == ".") continue;
        if (s == "..") {
            if (depth == 0) return true;
            --depth;
        } else ++depth;
    }

    for (const auto& part : target) {
        const auto s = part.string();
        if (s.empty() || s == ".") continue;
        if (s == "..") {
            if (depth == 0) return true;
            --depth;
        } else ++depth;
    }

    return false;
}

std::optional<int32_t> linuxUidFor(const std::shared_ptr<vh::rbac::identities::User>& user) {
    const auto uid = user ? user->linuxUid() : std::nullopt;
    if (!uid) return std::nullopt;
    return static_cast<int32_t>(*uid);
}

std::optional<int32_t> linuxGidFor(const std::shared_ptr<vh::rbac::identities::Group>& group) {
    const auto gid = group ? group->linuxGid() : std::nullopt;
    if (!gid) return std::nullopt;
    return static_cast<int32_t>(*gid);
}

std::optional<int32_t> userIdFor(const std::shared_ptr<vh::rbac::identities::User>& user) {
    if (!user) return std::nullopt;
    return static_cast<int32_t>(user->id);
}

// The server mirror's write gate (mirror/access/Access.hpp), checked by every mutating call here after its engine is
// known: a vault held as another server's copy changes through nothing but its core's log (which never calls these).
// The surfaces ask first and report the refusal in their own terms; this is the layer under all of them.
bool filesystemMirrorRefused(const std::shared_ptr<vh::storage::Engine>& engine, const std::string_view operation) {
    if (!engine || !engine->vault) return false;
    const auto why = vh::mirror::access::refusalReason(engine->vault->id);
    if (!why) return false;
    vh::log::Registry::fs()->debug("[Filesystem] {} refused in vault {}: {}", operation, engine->vault->id, *why);
    return true;
}

} // namespace

static void updateFile(pqxx::work& txn, const std::shared_ptr<File>& file) {
    const auto exists = txn.exec(pqxx::prepped{"fs_entry_exists_by_inode"}, file->inode).one_field_ref().as<bool>();
    const auto sizeRes = txn.exec(pqxx::prepped{"get_file_size_by_inode"}, file->inode);
    const auto existingSize = sizeRes.empty() ? 0 : sizeRes.one_field_ref().as<int64_t>();

    pqxx::params p;
    p.append(file->id);
    p.append(file->size_bytes);
    p.append(file->mime_type);
    p.append(file->content_hash);
    p.append(file->encryption_iv);
    p.append(file->encrypted_with_key_version);
    p.append(file->last_modified_by);
    p.append(std::optional<double>{});   // now

    file->updated_at = std::time(nullptr);
    txn.exec(pqxx::prepped{"update_file_only"}, p);

    // Signed: a shrinking file used to wrap the unsigned difference into a huge positive delta.
    vh::db::query::fs::Directory::addToAncestorStats(txn, file->parent_id,
                                                     static_cast<int64_t>(file->size_bytes) - existingSize,
                                                     exists ? 0 : 1, 0);
}

static void updateFSEntry(pqxx::work& txn, const std::shared_ptr<Entry>& entry) {
    pqxx::params p;
    p.append(entry->inode);
    p.append(entry->vault_id);
    p.append(entry->parent_id);
    p.append(entry->name);
    p.append(entry->base32_alias);
    p.append(entry->last_modified_by);
    p.append(to_utf8_string(entry->path.u8string()));
    p.append(entry->mode);
    p.append(entry->owner_uid);
    p.append(entry->group_gid);
    p.append(entry->is_hidden);
    p.append(entry->is_system);

    txn.exec(pqxx::prepped{"update_fs_entry_by_inode"}, p);
}

void Filesystem::init(const std::shared_ptr<Manager>& manager) {
    std::lock_guard lock(mutex_);
    storageManager_ = std::move(manager);
}

bool Filesystem::isReady() {
    std::lock_guard lock(mutex_);
    return static_cast<bool>(storageManager_);
}

int Filesystem::mkdirImpl(const MkdirContext& ctx) {
    const auto& absPath = ctx.path;
    auto engine = ctx.engine;

    log::Registry::fs()->debug("Creating directory at: {}", log::path(absPath));

    std::scoped_lock lock(mutex_);

    try {
        if (!storageManager_) {
            log::Registry::fs()->error("[Filesystem::mkdir] StorageManager is not initialized");
            return -EIO;
        }

        const auto& cache = runtime::Deps::get().fsCache;

        if (absPath.empty()) {
            log::Registry::fs()->error("[Filesystem::mkdir] Cannot create directory at empty path");
            return -EINVAL;
        }

        if (ctx.failIfExists && cache->entryExists(absPath)) return -EEXIST;

        std::vector<std::filesystem::path> toCreate;
        std::filesystem::path cur = absPath;

        while (!cur.empty() && !cache->entryExists(cur)) {
            toCreate.push_back(cur);
            cur = cur.parent_path();
        }

        std::ranges::reverse(toCreate);

        if (!engine)
            engine = storageManager_->resolveStorageEngine(absPath);

        if (!engine) {
            log::Registry::fs()->error("[Filesystem::mkdir] No storage engine found for path: {}", log::path(absPath));
            return -EIO;
        }
        if (!toCreate.empty() && filesystemMirrorRefused(engine, "mkdir")) return -EROFS;

        for (const auto& p : toCreate) {
            const auto path = makeAbsolute(p);
            log::Registry::fs()->debug("[Filesystem::mkdir] Creating directory at: {}", log::path(path));

            auto dir = std::make_shared<Directory>();

            dir->vault_id = engine->vault->id;
            dir->path = engine->fusePathToVaultPath(path);

            const auto parentPath = resolveParent(path);
            const auto parent = (ctx.parent && ctx.parent->fuse_path == parentPath)
                ? ctx.parent
                : cache->getEntry(parentPath);
            if (!parent) {
                log::Registry::fs()->error(
                    "[Filesystem::mkdir] Parent directory does not exist: {}",
                    log::path(path.parent_path()));
                return -ENOENT;
            }

            dir->parent_id = parent->id;
            dir->fuse_path = path;
            dir->name = path.filename();
            dir->base32_alias = id::Generator({ .namespace_token = dir->name }).generate();
            dir->backing_path = parent->backing_path / dir->base32_alias;
            dir->mode = ctx.mode;
            dir->owner_uid = linuxUidFor(ctx.user);
            dir->group_gid = linuxGidFor(ctx.group);
            dir->inode = cache->assignInode(path);
            dir->is_hidden = !dir->name.empty() && dir->name.front() == '.' && !dir->name.starts_with("..");
            dir->is_system = false;
            dir->created_by = dir->last_modified_by = userIdFor(ctx.user);
            dir->created_at = dir->updated_at = std::time(nullptr);

            dir->id = db::query::fs::Directory::upsertDirectory(dir);
            cache->cacheEntry(dir);

            try {
                std::filesystem::create_directories(dir->backing_path);
            } catch (const std::filesystem::filesystem_error& e) {
                log::Registry::fs()->error(
                    "[Filesystem::mkdir] Failed to create backing directory {}: {}",
                    log::file(dir->id, dir->backing_path),
                    e.what());

                if (e.code())
                    return -e.code().value();

                return -EIO;
            }
        }

        log::Registry::fs()->debug("Successfully created directory at: {}", log::path(absPath));
        return 0;
    } catch (const std::bad_alloc& ex) {
        log::Registry::fs()->error("[Filesystem::mkdir] Out of memory for {}: {}", log::path(absPath), ex.what());
        return -ENOMEM;
    } catch (const std::filesystem::filesystem_error& ex) {
        log::Registry::fs()->error("[Filesystem::mkdir] Filesystem error for {}: {}", log::path(absPath), ex.what());
        return ex.code() ? -ex.code().value() : -EIO;
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("[Filesystem::mkdir] Failed to create directory {}: {}", log::path(absPath), ex.what());
        return -EIO;
    } catch (...) {
        log::Registry::fs()->error("[Filesystem::mkdir] Unknown failure creating directory: {}", log::path(absPath));
        return -EIO;
    }
}

std::pair<int, std::shared_ptr<model::Entry>> Filesystem::mkdir(const FuseMkdirContext& ctx) {
    const auto& resolved = ctx.resolved;
    if (!resolved.ok()) return {-resolved.errnum, nullptr};
    if (!resolved.user) return {-EACCES, nullptr};
    if (!resolved.path || !resolved.engine || !resolved.parentEntry) return {-EINVAL, nullptr};

    const auto err = mkdir({
        .path = *resolved.path,
        .mode = ctx.mode == 0 ? static_cast<mode_t>(0755) : ctx.mode,
        .engine = resolved.engine,
        .user = resolved.user,
        .group = resolved.group,
        .parent = resolved.parentEntry,
        .failIfExists = true
    });
    if (err) return {err, nullptr};

    const auto entry = runtime::Deps::get().fsCache->getEntry(*resolved.path);
    if (!entry) return {-EIO, nullptr};
    return {0, entry};
}

void Filesystem::mkVault(const std::filesystem::path& absPath, unsigned int vaultId, mode_t mode) {
    if (absPath.empty()) throw std::runtime_error("Cannot create directory at empty path");
    log::Registry::fs()->debug("Creating vault directory at: {}", log::path(absPath));

    std::scoped_lock lock(mutex_);
    if (!storageManager_) throw std::runtime_error("StorageManager is not initialized");

    const auto vault = db::query::vault::Vault::getVault(vaultId);
    if (!vault) throw std::runtime_error("Vault with ID " + std::to_string(vaultId) + " does not exist");

    try {
        const auto dir = std::make_shared<Directory>();
        dir->vault_id = vaultId;
        dir->path = "/";
        dir->name = vault->effectiveFuseName();
        dir->parent_id = db::query::fs::Entry::getRootEntry()->id;
        dir->base32_alias = vault->mount_point;
        dir->backing_path = paths::getBackingPath() / dir->base32_alias;
        dir->fuse_path = absPath;
        dir->created_at = dir->updated_at = std::time(nullptr);
        dir->mode = mode;
        dir->inode = runtime::Deps::get().fsCache->assignInode(absPath);
        dir->is_hidden = false;
        dir->is_system = false;

        const auto root = db::query::fs::Entry::getRootEntry();

        dir->id = db::query::fs::Directory::upsertDirectory(dir);

        runtime::Deps::get().fsCache->cacheEntry(dir);

        if (!std::filesystem::exists(dir->backing_path)) std::filesystem::create_directories(dir->backing_path);

        log::Registry::fs()->debug("Successfully created vault directory at: {}", log::path(absPath));
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("Failed to create vault directory: {} - {}", log::path(absPath), ex.what());
        throw std::runtime_error("Failed to create vault directory: " + absPath.string() + " - " + ex.what());
    }
}

bool Filesystem::exists(const std::filesystem::path& absPath) {
    try {
        return runtime::Deps::get().fsCache->entryExists(absPath);
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("Error checking existence of path {}: {}", log::path(absPath), ex.what());
        return false;
    }
}

std::pair<int, std::shared_ptr<model::Symlink>>
Filesystem::createSymlink(const FuseCreateSymlinkContext& ctx) {
    const auto& resolved = ctx.resolved;
    const auto linkPath = resolved.path.value_or(std::filesystem::path{});
    const auto& target = ctx.target;

    std::scoped_lock lock(mutex_);

    try {
        if (!resolved.ok()) return {-resolved.errnum, nullptr};
        if (!resolved.user) return {-EACCES, nullptr};
        if (!resolved.path || !resolved.engine || !resolved.parentEntry) return {-EINVAL, nullptr};
        if (filesystemMirrorRefused(resolved.engine, "symlink")) return {-EROFS, nullptr};
        // A symlink made on a mirror is not taken as a pending change (no operation on the core makes one yet).
        if (resolved.engine && resolved.engine->vault && vh::mirror::access::held(resolved.engine->vault->id)) {
            vh::log::Registry::fs()->debug("[Filesystem] symlink refused in vault {}: not taken on a mirror",
                                           resolved.engine->vault->id);
            return {-EROFS, nullptr};
        }

        if (!storageManager_) {
            log::Registry::fs()->error("[Filesystem::createSymlink] StorageManager is not initialized");
            return {-EIO, nullptr};
        }

        if (target.empty()) return {-EINVAL, nullptr};

        const auto targetPath = std::filesystem::path(target);
        if (targetPath.is_absolute()) return {-EINVAL, nullptr};

        const auto& engine = resolved.engine;

        const auto& cache = runtime::Deps::get().fsCache;
        if (cache->entryExists(linkPath)) return {-EEXIST, nullptr};

        const auto parent = resolved.parentEntry;
        if (!parent) {
            log::Registry::fs()->error(
                "[Filesystem::createSymlink] Parent directory does not exist: {}",
                linkPath.parent_path().string());
            return {-ENOENT, nullptr};
        }

        const auto vaultPath = engine->fusePathToVaultPath(linkPath);
        if (targetEscapesVaultRoot(vaultPath, targetPath)) return {-EINVAL, nullptr};

        auto symlink = std::make_shared<Symlink>();
        symlink->parent_id = parent->id;
        symlink->vault_id = engine->vault->id;
        symlink->name = linkPath.filename();
        symlink->target = target;
        symlink->path = vaultPath;
        symlink->fuse_path = linkPath;
        symlink->base32_alias = id::Generator({ .namespace_token = symlink->name }).generate();
        symlink->backing_path = parent->backing_path / symlink->base32_alias;
        symlink->mode = 0777;
        symlink->owner_uid = linuxUidFor(resolved.user);
        symlink->group_gid = linuxGidFor(resolved.group);
        symlink->is_hidden = !symlink->name.empty() && symlink->name.starts_with('.');
        symlink->is_system = false;
        symlink->created_by = symlink->last_modified_by = userIdFor(resolved.user);
        symlink->created_at = std::time(nullptr);
        symlink->updated_at = symlink->created_at;
        symlink->inode = std::make_optional(cache->getOrAssignInode(linkPath));
        symlink->size_bytes = symlink->target.size();

        try {
            std::filesystem::create_directories(symlink->backing_path.parent_path());
            std::filesystem::create_symlink(symlink->target, symlink->backing_path);
        } catch (const std::filesystem::filesystem_error& ex) {
            log::Registry::fs()->error(
                "[Filesystem::createSymlink] Failed to create backing symlink for {}: {}",
                linkPath.string(),
                ex.what());
            return {ex.code() ? -ex.code().value() : -EIO, nullptr};
        } catch (const std::exception& ex) {
            log::Registry::fs()->error(
                "[Filesystem::createSymlink] Failed to create backing symlink for {}: {}",
                linkPath.string(),
                ex.what());
            return {-EIO, nullptr};
        }

        if (!symlinkStatusExists(symlink->backing_path)) {
            log::Registry::fs()->error(
                "[Filesystem::createSymlink] Failed to create backing symlink at: {}",
                log::file(symlink->id, symlink->backing_path));
            return {-EIO, nullptr};
        }

        symlink->id = db::query::fs::Symlink::upsertSymlink(symlink);
        cache->cacheEntry(symlink);

        log::Registry::fs()->debug("[Filesystem::createSymlink] Successfully created symlink at path: {}", linkPath.string());
        return {0, symlink};
    } catch (const std::bad_alloc& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createSymlink] Out of memory creating {}: {}",
            linkPath.string(),
            ex.what());
        return {-ENOMEM, nullptr};
    } catch (const std::filesystem::filesystem_error& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createSymlink] Filesystem error creating {}: {}",
            linkPath.string(),
            ex.what());
        return {ex.code() ? -ex.code().value() : -EIO, nullptr};
    } catch (const std::exception& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createSymlink] Failed to create symlink at path {}: {}",
            linkPath.string(),
            ex.what());
        return {-EIO, nullptr};
    } catch (...) {
        log::Registry::fs()->error(
            "[Filesystem::createSymlink] Unknown failure creating symlink at path: {}",
            linkPath.string());
        return {-EIO, nullptr};
    }
}

namespace {

// One entry of a copy: the source and where it goes. Planned before anything is written.
struct CopyItem {
    std::shared_ptr<Entry> source;
    std::filesystem::path to;       // destination FUSE path
    std::filesystem::path toVault;  // destination vault path
    std::string alias;
    std::filesystem::path backing;  // destination backing path (alias layout, under its destination parent)
    std::shared_ptr<File> content;  // files: the source row the copied bytes belong to (taken with them)
    bool resealed = false;          // opaque_v1: content is the copy's own sealing (new uid and generation)
};

constexpr std::string_view kHttpUploadTempPrefix = ".upload-http-";

// In-flight HTTP upload staging files (fuse/Bridge.cpp) are not content: they are never copied.
bool isUploadStaging(const std::string& name) {
    return name.starts_with(kHttpUploadTempPrefix) && name.ends_with(".part");
}

std::size_t depthOf(const std::filesystem::path& p) {
    return static_cast<std::size_t>(std::ranges::distance(p.begin(), p.end()));
}

bool isWithin(const std::filesystem::path& path, const std::filesystem::path& root) {
    const auto rel = path.lexically_normal().lexically_relative(root.lexically_normal());
    return !rel.empty() && rel.native() != ".." && !rel.native().starts_with("../");
}

// Copies a sealed backing file byte for byte (copy_file_range/sendfile under the hood), durably, to a fresh path.
void copyBackingBytes(const std::filesystem::path& from, const std::filesystem::path& to) {
    replaceFileAtomic(to, [&](const std::filesystem::path& temp) {
        std::filesystem::copy_file(from, temp, std::filesystem::copy_options::overwrite_existing);
    });
}

} // namespace

int Filesystem::copyImpl(const CopyContext& ctx, const bool checkOnly) {
    const auto& from = ctx.from;
    const auto& to = ctx.to;
    const auto& cache = runtime::Deps::get().fsCache;

    std::shared_ptr<Engine> engine = ctx.engine;
    std::shared_ptr<Entry> destParent;
    std::vector<CopyItem> items;

    // 1. Plan: what is copied where. Nothing is written yet.
    try {
        {
            std::scoped_lock lock(mutex_);
            if (!storageManager_) {
                log::Registry::fs()->error("[Filesystem::copy] StorageManager is not initialized");
                return -EIO;
            }
            if (!engine) engine = storageManager_->resolveStorageEngine(from);
            if (!engine) {
                log::Registry::fs()->error("[Filesystem::copy] No storage engine found for source path: {}", log::path(from));
                return -EIO;
            }
            const auto toEngine = storageManager_->resolveStorageEngine(to);
            if (!toEngine) {
                log::Registry::fs()->error("[Filesystem::copy] No storage engine found for destination path: {}", log::path(to));
                return -EIO;
            }
            if (toEngine->vault->id != engine->vault->id) {
                log::Registry::fs()->error("[Filesystem::copy] Cross-vault copy not supported: {} -> {}", from.string(), to.string());
                return -EXDEV;
            }
            if (filesystemMirrorRefused(engine, "copy")) return -EROFS;
        }

        if (from == to) return 0;

        const auto entry = cache->getEntry(from);
        if (!entry) {
            log::Registry::fs()->error("[Filesystem::copy] Source path does not exist: {}", log::path(from));
            return -ENOENT;
        }
        if (entry->isDirectory() && (!entry->parent_id || isWithin(to, from))) {
            log::Registry::fs()->error("[Filesystem::copy] Cannot copy {} into itself ({})", from.string(), to.string());
            return -EINVAL;
        }

        destParent = cache->getEntry(resolveParent(to));
        if (!destParent || !destParent->isDirectory()) {
            log::Registry::fs()->error("[Filesystem::copy] Destination parent does not exist: {}", to.parent_path().string());
            return -ENOENT;
        }
        if (cache->entryExists(to)) {
            log::Registry::fs()->error("[Filesystem::copy] Destination already exists: {}", to.string());
            return -EEXIST;
        }

        std::vector<std::shared_ptr<Entry>> sources{entry};
        if (entry->isDirectory()) {
            // From the database, the authority on what is under it (the cache can lag or hold stale entries).
            auto descendants = db::query::fs::Entry::listSubtree(entry->id);
            std::erase_if(descendants, [](const std::shared_ptr<Entry>& e) { return !e || isUploadStaging(e->name); });
            // Shallowest first, so every copied entry's destination parent is created before it.
            std::ranges::stable_sort(descendants, {}, [](const std::shared_ptr<Entry>& e) { return depthOf(e->path); });
            sources.insert(sources.end(), descendants.begin(), descendants.end());
        }

        const auto toVault = engine->fusePathToVaultPath(to);
        std::unordered_map<std::string, std::filesystem::path> backingOf;  // destination vault path -> backing path
        for (const auto& source : sources) {
            CopyItem item;
            item.source = source;
            if (source == entry) {
                item.toVault = toVault;
            } else {
                const auto rel = source->path.lexically_relative(entry->path);
                if (rel.empty() || rel.native().starts_with("..")) continue;  // not under the source (moved meanwhile)
                item.toVault = toVault / rel;
            }
            item.to = engine->vaultPathToFusePath(item.toVault);

            const auto parentVault = resolveParent(item.toVault);
            const auto parentBacking = source == entry ? destParent->backing_path : backingOf.at(parentVault.string());
            item.alias = id::Generator({ .namespace_token = item.to.filename().string() }).generate();
            item.backing = parentBacking / item.alias;
            if (source->isDirectory()) backingOf.emplace(item.toVault.string(), item.backing);

            if (source->isSymlink() &&
                targetEscapesVaultRoot(item.toVault, std::static_pointer_cast<Symlink>(source)->target)) {
                log::Registry::fs()->error("[Filesystem::copy] Symlink {} would point outside the vault at {}",
                                           log::file(source->id, source->path), log::path(item.toVault));
                return -EINVAL;
            }
            items.push_back(std::move(item));
        }
    } catch (const std::out_of_range&) {
        log::Registry::fs()->error("[Filesystem::copy] The source tree of {} changed while copying it", from.string());
        return -EAGAIN;
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("[Filesystem::copy] Failed to plan copying {} -> {}: {}", from.string(), to.string(), ex.what());
        return -EIO;
    }

    // 2. Authorize every entry before anything is written. A refusal propagates as thrown.
    if (ctx.authorize && !items.empty()) {
        std::vector<std::shared_ptr<Entry>> planned;
        planned.reserve(items.size());
        for (const auto& item : items) planned.push_back(item.source);
        ctx.authorize(planned, items.front().to);
    }
    if (checkOnly) return 0;

    const auto cleanup = [&items] {
        if (items.empty()) return;
        std::error_code ec;
        std::filesystem::remove_all(items.front().backing, ec);
    };

    try {
        // 3. Cloud files with no local copy are fetched first (metered and price-preflighted like any remote read):
        //    a copy needs its bytes now, and the next sync uploads it as a new object.
        const auto cloud = engine->type() == StorageType::Cloud ? std::static_pointer_cast<CloudEngine>(engine) : nullptr;
        uintmax_t required = 0;
        for (auto& item : items) {
            if (item.source->isDirectory() || item.source->isSymlink()) continue;
            auto file = db::query::fs::File::getFileById(item.source->id);
            if (!file) {
                log::Registry::fs()->error("[Filesystem::copy] Source file vanished: {}", log::file(item.source->id, item.source->path));
                return -ENOENT;
            }
            std::error_code ec;
            const bool local = std::filesystem::is_regular_file(file->backing_path, ec);
            if (local) required += std::filesystem::file_size(file->backing_path, ec);
            else if (file->size_bytes > 0) {
                if (!cloud) {
                    log::Registry::fs()->error("[Filesystem::copy] {} has no bytes on disk: refusing to create an unreadable copy",
                                               log::file(file->id, file->path));
                    return -EIO;
                }
                // The hydrated source copy and the new one both count against the quota.
                required += 2 * vh::vault::content::newSealedSize(file->size_bytes);
            }
        }

        // 4. Quota: everything the copy adds on disk, before any of it is written.
        if (required > 0 && required > engine->freeSpaceFor(required)) {
            log::Registry::fs()->warn("[Filesystem::copy] {} -> {} needs {} bytes, more than the vault has left",
                                      from.string(), to.string(), required);
            return -ENOSPC;
        }

        // 5. Bytes: directories, then each file's sealed bytes under its content lock with the row that describes
        //    them, so an overwrite, FUSE seal or key rotation of the source can't hand us bytes of one generation and
        //    the IV of another. Not under mutex_: copying can take a while and the destinations are fresh names.
        for (auto& item : items) {
            if (item.source->isDirectory()) {
                std::filesystem::create_directories(item.backing);
                continue;
            }
            if (item.source->isSymlink()) {
                std::filesystem::create_directories(item.backing.parent_path());
                std::filesystem::create_symlink(std::static_pointer_cast<Symlink>(item.source)->target, item.backing);
                continue;
            }

            if (cloud) {
                const auto file = db::query::fs::File::getFileById(item.source->id);
                std::error_code ec;
                if (file && file->size_bytes > 0 && !std::filesystem::is_regular_file(file->backing_path, ec))
                    (void)cloud->hydrate(file);
            }

            std::scoped_lock contentLock(contentWriteMutex(item.source->id));
            const auto current = db::query::fs::File::getFileById(item.source->id);
            if (!current) {
                cleanup();
                return -ENOENT;
            }
            std::filesystem::create_directories(item.backing.parent_path());
            std::error_code ec;
            const auto s3 = std::dynamic_pointer_cast<vault::model::S3Vault>(engine->vault);
            if (s3 && s3->storage_layout == vault::model::StorageLayout::OpaqueV1 && !current->encryption_iv.empty() &&
                std::filesystem::is_regular_file(current->backing_path, ec)) {
                // opaque_v1 (spec 01 §4.4): a copy is a new file, so its bytes are re-sealed under its own uid and a
                // new generation: no two objects carry the same ciphertext, and its header names the copy.
                const auto& em = engine->encryptionManager;
                auto copy = std::make_shared<File>(*current);
                copy->object_uid = crypto::id::newObjectUid();
                const auto key = em->currentKey();
                vault::facts::Hash hash;
                copy->encryption_iv = vault::content::resealFile(
                    current->backing_path,
                    {.vaultUid = em->vaultUid(), .generation = current->encryption_iv,
                     .keyVersion = current->encrypted_with_key_version, .objectUid = current->object_uid},
                    *em->historicalKeySnapshot(current->encrypted_with_key_version), item.backing, *key.key,
                    key.version, *copy->object_uid, &hash);
                copy->facts = vault::facts::known(*key.key, copy->encryption_iv, hash.digest(), current->encryption_iv);
                copy->encrypted_with_key_version = key.version;
                copy->content_hash = crypto::hash::blake2b(item.backing);
                item.content = copy;
                item.resealed = true;
                continue;
            }
            if (std::filesystem::is_regular_file(current->backing_path, ec)) copyBackingBytes(current->backing_path, item.backing);
            else if (current->size_bytes == 0) writeFileAtomic(item.backing, {});
            else {
                log::Registry::fs()->error("[Filesystem::copy] {} has no bytes on disk", log::file(current->id, current->path));
                cleanup();
                return -EIO;
            }
            item.content = current;
        }
    } catch (const ContentUnavailable& ex) {
        log::Registry::fs()->warn("[Filesystem::copy] {} -> {}: remote content unavailable: {}", from.string(), to.string(), ex.what());
        cleanup();
        return -ENODATA;
    } catch (const IntegrityError& ex) {
        log::Registry::fs()->error("[Filesystem::copy] {} -> {}: remote content failed authentication: {}", from.string(), to.string(), ex.what());
        cleanup();
        return -EIO;
    } catch (const std::filesystem::filesystem_error& ex) {
        log::Registry::fs()->error("[Filesystem::copy] Filesystem error copying {} -> {}: {}", from.string(), to.string(), ex.what());
        cleanup();
        return ex.code() ? -ex.code().value() : -EIO;
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("[Filesystem::copy] Failed to copy {} -> {}: {}", from.string(), to.string(), ex.what());
        cleanup();
        return -EIO;
    }

    // 6. Rows, shallowest first: each one adds itself to its ancestors' totals, so a copied directory ends up with
    //    the totals of what it holds (#158).
    std::scoped_lock lock(mutex_);
    std::optional<unsigned int> topId;
    try {
        if (cache->entryExists(to)) {
            cleanup();
            return -EEXIST;
        }
        const auto parentNow = cache->getEntry(resolveParent(to));
        if (!parentNow || parentNow->id != destParent->id) {
            cleanup();
            return -ENOENT;
        }

        std::unordered_map<std::string, unsigned int> idOf;  // destination vault path -> new row id
        const auto now = std::time(nullptr);
        for (auto& item : items) {
            const auto parentId = item.source == items.front().source
                                      ? destParent->id
                                      : idOf.at(resolveParent(item.toVault).string());
            const auto name = item.to.filename().string();
            const auto stamp = [&](Entry& e) {
                e.id = 0;
                e.vault_id = engine->vault->id;
                e.parent_id = static_cast<int32_t>(parentId);
                e.name = name;
                e.path = item.toVault;
                e.fuse_path = item.to;
                e.base32_alias = item.alias;
                e.backing_path = item.backing;
                e.created_by = e.last_modified_by = static_cast<int32_t>(ctx.userId);
                e.created_at = e.updated_at = now;
                e.is_hidden = !name.empty() && name.front() == '.' && !name.starts_with("..");
                e.is_system = false;
            };

            std::shared_ptr<Entry> created;
            if (item.source->isDirectory()) {
                auto dir = std::make_shared<Directory>(*std::static_pointer_cast<Directory>(item.source));
                stamp(*dir);
                dir->uid.reset();             // a copy is a new folder: upsertDirectory draws its own uid
                dir->inode = cache->assignInode(item.to);
                dir->size_bytes = 0;          // totals arrive with each copied child
                dir->file_count = 0;
                dir->subdirectory_count = 0;
                dir->id = db::query::fs::Directory::upsertDirectory(dir);
                idOf.emplace(item.toVault.string(), dir->id);
                created = dir;
            } else if (item.source->isSymlink()) {
                auto link = std::make_shared<Symlink>(*std::static_pointer_cast<Symlink>(item.source));
                stamp(*link);
                link->uid.reset();            // a copy is a new symlink: upsertSymlink draws its own uid
                link->inode = cache->getOrAssignInode(item.to);
                link->size_bytes = link->target.size();
                link->id = db::query::fs::Symlink::upsertSymlink(link);
                created = link;
            } else {
                // The row the bytes were copied with: same IV, key version, plaintext size and content hash.
                auto file = std::make_shared<File>(*item.content);
                stamp(*file);
                if (!item.resealed) file->object_uid.reset();   // a copy is a new file: upsertFile draws its own uid
                file->inode = cache->getOrAssignInode(item.to);
                file->id = db::query::fs::File::upsertFile(file);
                created = file;
            }
            if (!topId) topId = created->id;
            cache->cacheEntry(created);
        }
    } catch (const std::exception& ex) {
        log::Registry::fs()->error("[Filesystem::copy] Failed to record the copy {} -> {}: {}", from.string(), to.string(), ex.what());
        // Take back what was recorded: the top row with everything under it, off its ancestors' totals.
        try {
            if (topId) {
                db::query::fs::Directory::deleteDirectoryTree(*topId);
                for (const auto& item : items) cache->evictPath(item.to);
                cache->refreshDirStats(destParent->id);
            }
        } catch (const std::exception& undo) {
            log::Registry::fs()->error("[Filesystem::copy] Could not take back the partial copy at {}: {}", to.string(), undo.what());
        }
        cleanup();
        return -EIO;
    }

    // Derived artifacts (thumbnails, renders) are keyed by file id: the copies derive their own on demand.
    log::Registry::fs()->debug("[Filesystem::copy] Copied {} -> {} ({} entries)", from.string(), to.string(), items.size());
    return 0;
}

void Filesystem::removeImpl(const std::filesystem::path& path, const unsigned int userId,
                            const ChangeAuthorizer& authorize, const bool byProgram) {
    // A user's delete: its check and the removal under one hold of mutex_ (ChangeAuthorizer). Nothing below takes it.
    std::unique_lock structure(mutex_, std::defer_lock);
    if (authorize) {
        structure.lock();
        authorize();
    }
    const auto& cache = runtime::Deps::get().fsCache;
    const auto entry = cache->getEntry(path);
    if (!entry) throw std::runtime_error("[Filesystem] Path does not exist in cache: " + path.string());
    if (!entry->vault_id) throw std::runtime_error("[Filesystem] Entry has no associated vault ID: " + path.string());
    const auto ancestors = db::query::fs::Directory::ancestorsOf(entry->id);

    // !!! DO NOT CALL THIS FUNCTION DIRECTLY FROM FUSE CALLBACKS - WEBSOCKET OR INTERNAL ONLY !!!
    // This function recursively moves files to the trash (their content too) and deletes their backing paths
    // which is incompatible with how FUSE expects unlink/rmdir to behave.

    // Trashing ends a file id (its cache_index rows cascade): its sealed derived artifacts go with it.
    const auto engine = storageManager_ ? storageManager_->getEngine(*entry->vault_id) : nullptr;
    if (!engine) throw std::runtime_error("[Filesystem] No storage engine for the vault of " + path.string());
    vh::mirror::access::requireWritable(static_cast<uint32_t>(*entry->vault_id), "delete");
    const auto purgeDerived = [&engine](const unsigned int fileId) { engine->purgeDerivedArtifacts(fileId); };

    // The trash keeps each removed file's content, and local versioning its last generation (linked before its row goes;
    // the backing file is removed below, after the trash committed). Under the file's content lock with the row re-read: a seal, overwrite
    // or rotation that renamed new bytes over the backing file since `file` was read would otherwise be linked under
    // the old IV. The cache entry goes under the lock too, so a seal that waited for it finds nothing to write back.
    const auto trash = [&](const File& file) {
        std::scoped_lock contentLock(contentWriteMutex(file.id));
        const auto current = db::query::fs::File::getFileById(file.id);
        if (!current) return;   // deleted meanwhile
        auto kept = recovery::local::versions::retain(*engine, *current, recovery::local::Reason::Delete, {.actor = userId});
        auto hold = vh::trash::Hold::stage(*engine, *current, {.cause = "deleted", .by_program = byProgram});
        db::Transactions::exec("Filesystem::remove", [&](pqxx::work& txn) {
            kept.attach(txn);
            hold.trash(txn, userId);
        });
        kept.committed();
        hold.committed();
        if (!file.fuse_path.empty()) cache->evictPath(file.fuse_path);
    };

    if (entry->isDirectory()) {
        for (const auto& file : db::query::fs::File::listFilesInDir(*entry->vault_id, entry->path, true)) {
            trash(*file);
            cache->evictPath(file->fuse_path);
            purgeDerived(file->id);
        }
        // Trashing files never removes folders (#168): the directory, its subfolders and any symlinks are still
        // there. Delete what is left, off its ancestors' totals. Its subfolders and symlinks leave the cache too: a
        // stale cached subfolder answered lookups after the delete and became the (deleted) parent of anything
        // created again at its path.
        const auto remaining = db::query::fs::Entry::listSubtree(entry->id);
        db::query::fs::Directory::deleteDirectoryTree(entry->id);
        for (const auto& e : remaining)
            if (e) cache->evictPath(engine->vaultPathToFusePath(e->path));
        cache->evictPath(path);
    }
    else if (entry->isSymlink()) {
        db::query::fs::Symlink::deleteSymlink(std::static_pointer_cast<Symlink>(entry));
        cache->evictPath(path);
    }
    else {
        trash(static_cast<const File&>(*entry));
        cache->evictPath(path);
        purgeDerived(entry->id);
    }

    if (entry->isSymlink()) {
        if (symlinkStatusExists(entry->backing_path)) std::filesystem::remove(entry->backing_path);
    } else if (std::filesystem::exists(entry->backing_path)) std::filesystem::remove_all(entry->backing_path);

    // fs.dir.list reads directory totals from the cache: refresh what the delete changed (#158). Deleting never
    // removes the parent folder (#168); the loop only guards against a concurrent delete of it.
    for (const auto id : ancestors)
        if (cache->refreshDirStats(id)) break;
}

std::mutex& Filesystem::contentWriteMutex(const uint32_t fileId) {
    static std::array<std::mutex, 128> stripes;
    return stripes[fileId % stripes.size()];
}

namespace {

// Whether readers hold the content's header to its file's uid. A local vault does so only from the day it gets a bucket,
// and attaching one seals what names another file again (vault/RemoteAttach).
bool holdsContentToItsUid(const vh::storage::Engine& engine) {
    const auto s3 = std::dynamic_pointer_cast<vh::vault::model::S3Vault>(engine.vault);
    return s3 && s3->storage_layout == vh::vault::model::StorageLayout::OpaqueV1;
}

// The bytes a SealedWriter left at `at` name, in their header, the file they were sealed as, and that has to be `f`: a
// new file takes the uid of a sealing made for it, and what names another file is sealed again under f's own uid.
// Otherwise it would be stored and could neither be opened nor sent ("object_mismatch"). Bytes that somebody else's
// generation stands for (a restored version, what a mirror submits) stay as they are where no reader asks for the uid.
void nameItsFile(const vh::storage::Engine& engine, File& f, const std::filesystem::path& at, SealedContent& sealed) {
    if (!vh::vault::content::isVhf1(sealed.encryption_iv) || !engine.encryptionManager) return;
    if (!sealed.names_new_file && !holdsContentToItsUid(engine)) return;
    const auto& em = *engine.encryptionManager;
    const auto named = vh::vault::content::objectUidIn(
        at, {.vaultUid = em.vaultUid(), .generation = sealed.encryption_iv, .keyVersion = sealed.key_version},
        em.historicalKeySnapshot(sealed.key_version));
    if (!f.object_uid) f.object_uid = sealed.names_new_file ? named : vh::crypto::id::newObjectUid();
    if (*f.object_uid == named) return;

    vh::storage::disk::require(vh::vault::content::newSealedSize(sealed.plaintext_size));
    const auto own = std::make_shared<File>();
    own->object_uid = f.object_uid;
    replaceFileAtomic(at, [&](const std::filesystem::path& temp) {
        em.resealFileToCurrent(at, sealed.encryption_iv, sealed.key_version, temp, own);
    });
    sealed.encryption_iv = own->encryption_iv;
    sealed.key_version = own->encrypted_with_key_version;
    sealed.facts = own->facts;
    sealed.content_hash.reset();   // of other bytes: createFile hashes these
}

}

std::shared_ptr<File> Filesystem::createFileImpl(const NewFileContext& ctx) {
    if (!ctx.user) throw std::runtime_error("[Filesystem] File creation requires a user");

    const auto engine = ctx.engine ? ctx.engine : storageManager_->resolveStorageEngine(ctx.path);
    if (!engine) throw std::runtime_error("[Filesystem] No storage engine found for file creation");
    if (engine->vault) vh::mirror::access::requireWritable(engine->vault->id, "a file write");

    log::Registry::fs()->debug("Creating file at path: {}, fuse_path: {}", log::path(ctx.path), log::path(ctx.fuse_path));

    const auto& cache = runtime::Deps::get().fsCache;

    if (ctx.path.empty()) throw std::runtime_error("Cannot create file at empty path");
    // Whoever writes asked for the vault's quota already, or has none to ask for (the S3 gateway): this is the disk's.
    if (const auto size = ctx.source ? ctx.source->size : ctx.buffer.size()) {
        const auto needed = vh::vault::content::newSealedSize(size);
        vh::trash::makeRoomOnDisk(*engine, needed);
        if (!ctx.accepted) storage::disk::require(needed);
    }
    if (cache->entryExists(ctx.fuse_path)) {
        // A create (overwrite false) never returns what is already there: a caller that lost a create race must not
        // report its bytes as stored (`vh fs put`, share uploads, restores of a new file). EEXIST either way.
        if (!ctx.overwrite) {
            const auto entry = cache->getEntry(ctx.fuse_path);
            throw std::filesystem::filesystem_error(
                entry && entry->isDirectory() ? "[Filesystem] Cannot create file at path, a directory already exists"
                                              : "[Filesystem] Cannot create file at path, a file already exists",
                ctx.fuse_path,
                std::make_error_code(std::errc::file_exists));
        }

        log::Registry::fs()->debug("File already exists at path: {}, overwriting", log::path(ctx.fuse_path));
        auto entry = cache->getEntry(ctx.fuse_path);
        if (entry->isDirectory()) {
            log::Registry::fs()->error("Cannot overwrite directory with file at path: {}", log::path(ctx.fuse_path));
            throw std::filesystem::filesystem_error(
                "[Filesystem] Cannot overwrite directory with file",
                ctx.fuse_path,
                std::make_error_code(std::errc::file_exists));
        }

        const auto f = std::static_pointer_cast<File>(entry);

        // Overwrites, FUSE seals and key rotation of one file are serialized (one lock per file id), so a conditional
        // write (expected_source_id) is a true compare-and-swap and rotation can't rename stale bytes over new ones.
        // Blobs the version capture frees (keep_last) are unlinked after the content lock is released.
        const recovery::local::versions::DeferBlobFrees deferFrees;
        std::scoped_lock contentLock(contentWriteMutex(f->id));
        if (cache->getEntry(ctx.fuse_path) != entry)
            throw ContentConflict("The file was replaced while it was being saved");
        if (ctx.expected_source_id) {
            if (storage::generationOf(*f).sourceId() != *ctx.expected_source_id)
                throw ContentConflict("The file changed since it was read");
            if (f->inode && fuse::WorkingCopies::instance().isOpen(*f->inode))
                throw ContentConflict("The file is open through the mounted filesystem");
        }
        std::filesystem::create_directories(entry->backing_path.parent_path());

        // Crash-safe order: new ciphertext -> sidecar (fsynced), row updated, sidecar renamed over the backing file.
        // A crash before the row update leaves the old bytes and row; after it, recovery promotes the sidecar (it
        // authenticates under the row). A failed row update removes the sidecar: old bytes, old row, cache untouched.
        const auto staged = std::make_shared<File>(*f);
        const auto sidecar = contentSidecarPath(entry->backing_path);
        std::error_code ec;
        const auto existing = std::filesystem::status(entry->backing_path, ec);
        const auto mode = static_cast<mode_t>(
            ec || !std::filesystem::exists(existing) ? 0600 : static_cast<unsigned>(existing.permissions()) & 0777u);
        ec.clear();
        std::filesystem::remove(sidecar, ec);  // a leftover is settled by startup recovery; we hold the file's lock
        try {
            std::optional<std::string> sealedHash;
            if (ctx.sealed) {
                auto sealed = ctx.sealed(sidecar);
                if (!staged->object_uid && staged->inode)
                    staged->object_uid = db::query::fs::File::objectUidByInode(*staged->inode);
                nameItsFile(*engine, *staged, sidecar, sealed);
                sealedHash = sealed.content_hash;
                std::filesystem::permissions(sidecar, static_cast<std::filesystem::perms>(mode),
                                             std::filesystem::perm_options::replace);
                fsyncFile(sidecar);
                staged->encryption_iv = sealed.encryption_iv;
                staged->encrypted_with_key_version = sealed.key_version;
                staged->size_bytes = sealed.plaintext_size;
                staged->facts = sealed.facts;
                staged->mime_type = sealed.mime_type ? *sealed.mime_type : inferMimeTypeFromPath(ctx.path);
            } else if (ctx.source) {
                const auto plaintextSize = ctx.source->size;
                if (plaintextSize == 0) {
                    writeFileExclusive(sidecar, {}, mode);
                    staged->encryption_iv.clear();
                    staged->encrypted_with_key_version = 0;
                } else {
                    engine->encryptionManager->encryptToFile(*ctx.source, sidecar, staged);
                    std::filesystem::permissions(sidecar, static_cast<std::filesystem::perms>(mode),
                                                 std::filesystem::perm_options::replace);
                    fsyncFile(sidecar);
                }
                staged->size_bytes = plaintextSize;
                staged->mime_type = mimeTypeOf(*ctx.source, ctx.path);
            } else if (!ctx.buffer.empty()) {
                const auto ciphertext = engine->encryptionManager->encrypt(ctx.buffer, staged);
                writeFileExclusive(sidecar, ciphertext, mode);
                staged->size_bytes = ctx.buffer.size();
                staged->mime_type = Magic::get_mime_type_from_buffer(ctx.buffer);
            } else {
                writeFileExclusive(sidecar, {}, mode);
                staged->encryption_iv.clear();
                staged->encrypted_with_key_version = 0;
                staged->size_bytes = 0;
                staged->mime_type = inferMimeTypeFromPath(ctx.path);
            }
            fsyncDirectory(entry->backing_path.parent_path());

            staged->content_hash = sealedHash ? *sealedHash : hash::blake2b(sidecar);
            staged->facts = vault::facts::dated(staged->facts, staged->encryption_iv, ctx.source_modified_at);
            staged->last_modified_by = userIdFor(ctx.user);
            staged->updated_at = std::time(nullptr);

            // Local versioning keeps the generation being replaced (a link to its inode, staged before the row
            // changes; the rename below never writes that inode again), recorded in the row's transaction.
            auto kept = recovery::local::versions::retain(
                *engine, *f, ctx.version_reason.value_or(recovery::local::Reason::Overwrite),
                {.actor = ctx.user ? std::make_optional(ctx.user->id) : std::nullopt, .asked = ctx.asked,
                 .next = staged->facts, .must_keep = ctx.must_keep});
            db::Transactions::exec("Filesystem::createFile overwrite", [&](pqxx::work& txn) {
                kept.attach(txn);
                db::query::fs::File::updateFile(txn, staged, ctx.mtime);
            });
            kept.committed();
        } catch (...) {
            std::filesystem::remove(sidecar, ec);
            throw;
        }

        // The row describes the sidecar now; a failed rename leaves it for recovery to promote.
        std::filesystem::rename(sidecar, entry->backing_path);
        fsyncDirectory(entry->backing_path.parent_path());

        f->encryption_iv = staged->encryption_iv;
        f->encrypted_with_key_version = staged->encrypted_with_key_version;
        f->size_bytes = staged->size_bytes;
        f->mime_type = staged->mime_type;
        f->content_hash = staged->content_hash;
        f->last_modified_by = staged->last_modified_by;
        f->updated_at = staged->updated_at;
        // The size difference reached every ancestor's row; the cached directories (fs.dir.list) follow.
        if (f->parent_id) runtime::Deps::get().fsCache->refreshDirStats(*f->parent_id);

        // The new IV is a new source generation: earlier thumbnails no longer match it and are regenerated.
        if (f->size_bytes > 0)
            preview::render::enqueueThumbnails(engine, f, ctx.buffer);

        return f;
    }

    const auto parent = runtime::Deps::get().fsCache->getEntry(resolveParent(ctx.fuse_path));
    if (!parent) {
        log::Registry::fs()->error("Parent directory does not exist for path: {}", log::path(ctx.fuse_path));
        throw std::filesystem::filesystem_error(
            "[Filesystem] Parent directory does not exist",
            ctx.fuse_path,
            std::make_error_code(std::errc::no_such_file_or_directory));
    }

    const auto f = std::make_shared<File>();
    f->parent_id = parent->id;
    f->vault_id = engine->vault->id;
    f->name = ctx.path.filename();
    f->path = ctx.path;
    f->fuse_path = ctx.fuse_path;
    f->base32_alias = id::Generator({ .namespace_token = f->name }).generate();
    f->backing_path = parent->backing_path / f->base32_alias;
    f->mode = ctx.mode;
    f->owner_uid = linuxUidFor(ctx.user);
    f->group_gid = linuxGidFor(ctx.group);
    f->is_hidden = ctx.path.filename().string().starts_with('.');
    f->created_by = f->last_modified_by = userIdFor(ctx.user);
    f->created_at = f->updated_at = std::time(nullptr);
    f->inode = std::make_optional(cache->getOrAssignInode(ctx.fuse_path));
    f->mime_type = ctx.source
        ? mimeTypeOf(*ctx.source, ctx.path)
        : (ctx.buffer.empty() ? inferMimeTypeFromPath(ctx.path) : Magic::get_mime_type_from_buffer(ctx.buffer));
    f->size_bytes = ctx.source ? ctx.source->size : ctx.buffer.size();

    // The object uid the row will carry, so the VHF1 header names it: a row this one replaces (same inode: the same
    // file written again) keeps its uid (db::query::fs::File::upsertFile), anything else draws a new one when sealed.
    if (f->inode) f->object_uid = db::query::fs::File::objectUidByInode(*f->inode);
    // A new file whose uid was chosen before it was created (a change made on a mirror, its execution on the core).
    if (!f->object_uid && f->vault_id)
        f->object_uid = db::query::fs::AssignedUid::forPath(static_cast<uint32_t>(*f->vault_id), f->path);

    // A new file at a fresh alias. Created exclusively or replaced by rename, never written in place: a retained
    // generation may share an existing backing inode (recovery.md, "Local storage").
    std::filesystem::create_directories(f->backing_path.parent_path());
    std::optional<std::string> sealedHash;
    if (ctx.sealed) {
        replaceFileAtomic(f->backing_path, [&](const std::filesystem::path& temp) {
            std::filesystem::remove(temp);   // a SealedWriter creates its destination itself (private random name)
            auto sealed = ctx.sealed(temp);
            nameItsFile(*engine, *f, temp, sealed);
            sealedHash = sealed.content_hash;
            f->encryption_iv = sealed.encryption_iv;
            f->encrypted_with_key_version = sealed.key_version;
            f->size_bytes = sealed.plaintext_size;
            f->facts = sealed.facts;
            if (sealed.mime_type) f->mime_type = sealed.mime_type;
        });
    } else if (ctx.source && f->size_bytes > 0) {
        replaceFileAtomic(f->backing_path, [&](const std::filesystem::path& temp) {
            engine->encryptionManager->encryptToFile(*ctx.source, temp, f);
        });
    } else if (ctx.source || ctx.buffer.empty()) writeFileExclusive(f->backing_path, {}, 0600);
    else {
        const auto ciphertext = engine->encryptionManager->encrypt(ctx.buffer, f);
        writeFileAtomic(f->backing_path, ciphertext);
    }

    f->content_hash = sealedHash ? *sealedHash : hash::blake2b(f->backing_path);
    f->facts = vault::facts::dated(f->facts, f->encryption_iv, ctx.source_modified_at);

    if (!std::filesystem::exists(f->backing_path))
        throw std::runtime_error("[Filesystem] Failed to create real file at: " + f->backing_path.string());

    try {
        f->id = db::query::fs::File::upsertFile(f);
    } catch (const db::query::fs::File::PathTaken&) {
        // Created by someone else since the check above. Our backing file belongs to no row: it goes, and the write is
        // what it would have been a moment later, a refused create or an overwrite.
        std::error_code ec;
        std::filesystem::remove(f->backing_path, ec);
        if (!ctx.overwrite)
            throw std::filesystem::filesystem_error("[Filesystem] Cannot create file at path, it already exists",
                                                    ctx.fuse_path, std::make_error_code(std::errc::file_exists));
        // A sealed writer runs once (it may consume what it commits).
        if (ctx.sealed || !cache->entryExists(ctx.fuse_path))
            throw ContentConflict("The file was created while it was being saved");
        return createFileImpl(ctx);
    }
    cache->cacheEntry(f);

    if (f->size_bytes > 0)
        preview::render::enqueueThumbnails(engine, f, ctx.buffer);

    log::Registry::fs()->debug("Successfully created file at path: {}", log::path(ctx.path));
    return f;
}

std::pair<int, std::shared_ptr<model::Entry>>
Filesystem::createFileImpl(const FuseCreateFileContext& ctx) {
    const auto& resolved = ctx.resolved;
    const auto path = resolved.path.value_or(std::filesystem::path{});

    std::scoped_lock lock(mutex_);

    try {
        if (!resolved.ok()) return {-resolved.errnum, nullptr};
        if (!resolved.user) return {-EACCES, nullptr};
        if (!resolved.path || !resolved.engine || !resolved.parentEntry) return {-EINVAL, nullptr};
        if (filesystemMirrorRefused(resolved.engine, "create")) return {-EROFS, nullptr};
        if (!storage::disk::fits(1)) {
            vh::trash::makeRoomOnDisk(*resolved.engine, 1ULL << 20);   // nothing is known yet of what will be written
            if (!storage::disk::fits(1)) return {-ENOSPC, nullptr};
        }

        if (!storageManager_) {
            log::Registry::fs()->error("[Filesystem::createFile] StorageManager is not initialized");
            return {-EIO, nullptr};
        }

        const auto& engine = resolved.engine;

        const auto& cache = runtime::Deps::get().fsCache;

        log::Registry::fs()->debug("[Filesystem::createFile] Creating file at path: {}", log::path(path));

        const auto parent = resolved.parentEntry;
        if (!parent) {
            log::Registry::fs()->error(
                "[Filesystem::createFile] Parent directory does not exist: {}",
                log::path(path.parent_path()));
            return {-ENOENT, nullptr};
        }

        if (cache->entryExists(path)) {
            log::Registry::fs()->error(
                "[Filesystem::createFile] File already exists: {}",
                log::path(path));
            return {-EEXIST, nullptr};
        }

        auto f = std::make_shared<File>();
        f->parent_id = parent->id;
        f->vault_id = engine->vault->id;
        f->name = path.filename();
        f->path = engine->fusePathToVaultPath(path);
        f->fuse_path = path;
        f->base32_alias = id::Generator({ .namespace_token = f->name }).generate();
        f->backing_path = parent->backing_path / f->base32_alias;
        f->mode = ctx.mode;
        f->owner_uid = linuxUidFor(resolved.user);
        f->group_gid = linuxGidFor(resolved.group);
        f->is_hidden = !f->name.empty() && f->name.starts_with('.');
        f->created_by = f->last_modified_by = userIdFor(resolved.user);
        f->created_at = std::time(nullptr);
        f->updated_at = f->created_at;
        f->inode = std::make_optional(cache->getOrAssignInode(path));
        f->mime_type = inferMimeTypeFromPath(path.filename());
        f->size_bytes = 0;

        try {
            std::filesystem::create_directories(f->backing_path.parent_path());
            writeFileExclusive(f->backing_path, {}, 0600);
        } catch (const std::filesystem::filesystem_error& ex) {
            log::Registry::fs()->error(
                "[Filesystem::createFile] Failed to create backing file for {}: {}",
                log::path(path),
                ex.what());
            return {ex.code() ? -ex.code().value() : -EIO, nullptr};
        } catch (const std::exception& ex) {
            log::Registry::fs()->error(
                "[Filesystem::createFile] Failed to create backing file for {}: {}",
                log::path(path),
                ex.what());
            return {-EIO, nullptr};
        }

        if (!std::filesystem::exists(f->backing_path)) {
            log::Registry::fs()->error(
                "[Filesystem::createFile] Failed to create real file at: {}",
                log::file(f->id, f->backing_path));
            return {-EIO, nullptr};
        }

        f->content_hash = hash::blake2b(f->backing_path);
        try {
            f->id = db::query::fs::File::upsertFile(f);
        } catch (const db::query::fs::File::PathTaken&) {
            std::error_code ec;
            std::filesystem::remove(f->backing_path, ec);
            return {-EEXIST, nullptr};
        }
        cache->cacheEntry(f);

        log::Registry::fs()->debug("[Filesystem::createFile] Successfully created file at path: {}", log::path(path));
        return {0, f};
    } catch (const std::bad_alloc& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createFile] Out of memory creating {}: {}",
            log::path(path),
            ex.what());
        return {-ENOMEM, nullptr};
    } catch (const std::filesystem::filesystem_error& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createFile] Filesystem error creating {}: {}",
            log::path(path),
            ex.what());
        return {ex.code() ? -ex.code().value() : -EIO, nullptr};
    } catch (const std::exception& ex) {
        log::Registry::fs()->error(
            "[Filesystem::createFile] Failed to create file at path {}: {}",
            log::path(path),
            ex.what());
        return {-EIO, nullptr};
    } catch (...) {
        log::Registry::fs()->error(
            "[Filesystem::createFile] Unknown failure creating file at path: {}",
            log::path(path));
        return {-EIO, nullptr};
    }
}

bool vh::fs::isUploadStagingName(const std::string_view name) noexcept {
    return name.starts_with(kHttpUploadTempPrefix) && name.ends_with(".part");
}

// ---- a vault held here as a Live mirror: each mutator's body runs as a pending change (mirror::submit::Local) ----------

namespace {

// A body's error code, carried out of Local::run (which takes a throw as "the change failed").
struct FilesystemPendingError {
    int err;
};

std::shared_ptr<Engine> filesystemEngineOf(const std::shared_ptr<Manager>& manager, const std::filesystem::path& fusePath) {
    return manager ? manager->resolveStorageEngine(fusePath) : nullptr;
}

std::shared_ptr<vh::rbac::identities::User> filesystemPersonOf(const unsigned int userId) {
    const auto& ids = vh::runtime::Deps::get().identityManager;
    return ids ? ids->user(userId) : nullptr;
}

// Runs `body` (returning 0 or -errno) inside `pending`: an error is a change that failed (nothing pending is left when
// nothing changed).
int filesystemRunPending(vh::mirror::submit::Local& pending, const std::function<int()>& body) {
    int err = 0;
    try {
        pending.run([&] {
            err = body();
            if (err) throw FilesystemPendingError{err};
        });
    } catch (const FilesystemPendingError& e) {
        return e.err;
    }
    return err;
}

}

int Filesystem::mkdir(const MkdirContext& ctx) {
    const auto engine = ctx.engine ? ctx.engine : filesystemEngineOf(storageManager_, ctx.path);
    if (!engine || !engine->vault || !ctx.user) return mkdirImpl(ctx);
    vh::mirror::submit::Local pending(ctx.user, engine->vault->id, "mkdir");
    if (!pending.active()) return mkdirImpl(ctx);
    const auto& cache = runtime::Deps::get().fsCache;
    if (cache->entryExists(ctx.path)) return ctx.failIfExists ? -EEXIST : 0;
    // One folder at a time on a mirror: its parent must exist (a pending change creates exactly one entry).
    if (!cache->entryExists(ctx.path.parent_path())) return -ENOENT;
    (void)pending.creates(engine->fusePathToVaultPath(ctx.path));
    return filesystemRunPending(pending, [&] { return mkdirImpl(ctx); });
}

int Filesystem::rename(const std::filesystem::path& oldPath, const std::filesystem::path& newPath,
                       const std::shared_ptr<rbac::identities::User>& user, std::shared_ptr<Engine> engine,
                       const RenameMode mode, const ChangeAuthorizer& authorize) {
    if (!engine) engine = filesystemEngineOf(storageManager_, oldPath);
    if (!engine || !engine->vault || !user || oldPath == newPath)
        return renameImpl(oldPath, newPath, user, engine, mode, authorize);
    const auto from = engine->fusePathToVaultPath(oldPath);
    const auto to = engine->fusePathToVaultPath(newPath);
    vh::mirror::submit::Local pending(user, engine->vault->id, from.parent_path() == to.parent_path() ? "rename" : "move");
    if (!pending.active()) return renameImpl(oldPath, newPath, user, engine, mode, authorize);
    const auto& cache = runtime::Deps::get().fsCache;
    if (!cache->entryExists(oldPath)) return -ENOENT;
    pending.on(from, true);   // the moved entry names the change (a folder re-stamps what is under it)
    if (cache->entryExists(newPath)) {
        if (mode == RenameMode::NoReplace) return -EEXIST;
        // rename(2) over an existing entry: the core removes it first, then moves (both under this one change).
        pending.on(to, true);
        pending.arg("replace", true);
    }
    pending.into(to);
    return filesystemRunPending(pending, [&] { return renameImpl(oldPath, newPath, user, engine, mode, authorize); });
}

void Filesystem::remove(const std::filesystem::path& path, const unsigned int userId,
                        const ChangeAuthorizer& authorize, const bool byProgram) {
    const auto engine = filesystemEngineOf(storageManager_, path);
    if (engine && engine->vault && isUploadStagingName(path.filename().string())) {
        const vh::mirror::submit::Scratch scratch(engine->vault->id);
        return removeImpl(path, userId, authorize, byProgram);
    }
    const auto person = engine && engine->vault ? filesystemPersonOf(userId) : nullptr;
    if (!person) return removeImpl(path, userId, authorize, byProgram);
    vh::mirror::submit::Local pending(person, engine->vault->id, "remove");
    if (!pending.active()) return removeImpl(path, userId, authorize, byProgram);
    pending.on(engine->fusePathToVaultPath(path), true);
    pending.run([&] { removeImpl(path, userId, authorize, byProgram); });
}

int Filesystem::copy(const CopyContext& ctx, const bool checkOnly) {
    if (checkOnly) return copyImpl(ctx, true);
    const auto engine = ctx.engine ? ctx.engine : filesystemEngineOf(storageManager_, ctx.from);
    const auto person = engine && engine->vault ? filesystemPersonOf(ctx.userId) : nullptr;
    if (!person) return copyImpl(ctx);
    // On a mirror a copy is the core's to make: its new entries come back in the log with the core's uids.
    vh::mirror::submit::Local pending(person, engine->vault->id, "copy");
    if (!pending.active()) return copyImpl(ctx);
    const auto& cache = runtime::Deps::get().fsCache;
    if (!cache->entryExists(ctx.from)) return -ENOENT;
    if (cache->entryExists(ctx.to)) return -EEXIST;
    pending.on(engine->fusePathToVaultPath(ctx.from), false);
    pending.into(engine->fusePathToVaultPath(ctx.to));
    pending.submitOnly();
    pending.run([] {});
    return 0;
}

std::shared_ptr<File> Filesystem::createFile(const NewFileContext& ctx) {
    const auto engine = ctx.engine ? ctx.engine : filesystemEngineOf(storageManager_, ctx.path);
    if (engine && engine->vault && isUploadStagingName(ctx.path.filename().string())) {
        const vh::mirror::submit::Scratch scratch(engine->vault->id);
        return createFileImpl(ctx);
    }
    if (!ctx.user || !engine || !engine->vault) return createFileImpl(ctx);
    vh::mirror::submit::Local pending(ctx.user, engine->vault->id, "write");
    if (!pending.active()) return createFileImpl(ctx);
    const auto existing = runtime::Deps::get().fsCache->getEntry(ctx.fuse_path);
    if (existing) {
        const auto file = std::dynamic_pointer_cast<File>(existing);
        // What createFileImpl refuses (a folder there, a create over a file) it refuses with nothing pending.
        if (!file || !ctx.overwrite) return createFileImpl(ctx);
        pending.on(ctx.path, false);
        pending.base(storage::generationOf(*file).sourceId());
    } else {
        (void)pending.creates(ctx.path);
    }
    std::shared_ptr<File> out;
    pending.run([&] {
        out = createFileImpl(ctx);
        if (out) pending.content(*out);
    });
    return out;
}

std::pair<int, std::shared_ptr<model::Entry>> Filesystem::createFile(const FuseCreateFileContext& ctx) {
    const auto& resolved = ctx.resolved;
    if (resolved.ok() && resolved.path && resolved.engine && resolved.engine->vault &&
        isUploadStagingName(resolved.path->filename().string())) {
        const vh::mirror::submit::Scratch scratch(resolved.engine->vault->id);
        return createFileImpl(ctx);
    }
    if (!resolved.ok() || !resolved.user || !resolved.path || !resolved.engine || !resolved.engine->vault)
        return createFileImpl(ctx);
    vh::mirror::submit::Local pending(resolved.user, resolved.engine->vault->id, "write");
    if (!pending.active()) return createFileImpl(ctx);
    if (runtime::Deps::get().fsCache->entryExists(*resolved.path)) return {-EEXIST, nullptr};
    (void)pending.creates(resolved.engine->fusePathToVaultPath(*resolved.path));
    std::pair<int, std::shared_ptr<model::Entry>> out{-EIO, nullptr};
    const auto err = filesystemRunPending(pending, [&] {
        out = createFileImpl(ctx);
        if (out.first == 0)
            if (const auto file = std::dynamic_pointer_cast<File>(out.second)) pending.content(*file);
        return out.first;
    });
    if (err) return {err, nullptr};
    return out;
}

void RenameJournal::rollback() noexcept {
    for (auto it = moved.rbegin(); it != moved.rend(); ++it) {
        std::error_code ec;
        std::filesystem::rename(it->second, it->first, ec);
        if (ec) {
            try {
                log::Registry::fs()->error("[Filesystem::rename] Rollback could not move {} back to {}: {}",
                                           it->second.string(), it->first.string(), ec.message());
            } catch (...) {}
        }
    }
    // Only what the rename created; a folder only once it is empty again.
    for (auto it = created.rbegin(); it != created.rend(); ++it) {
        std::error_code ec;
        std::filesystem::remove(*it, ec);
    }
    moved.clear();
    created.clear();
}

namespace {

// The rename works on copies: the cached entries (shared with every in-flight FUSE op) change only once it commits.
std::shared_ptr<Entry> cloneEntry(const std::shared_ptr<Entry>& e) {
    if (const auto d = std::dynamic_pointer_cast<Directory>(e)) return std::make_shared<Directory>(*d);
    if (const auto s = std::dynamic_pointer_cast<Symlink>(e)) return std::make_shared<Symlink>(*s);
    if (const auto f = std::dynamic_pointer_cast<File>(e)) return std::make_shared<File>(*f);
    throw std::runtime_error("unknown entry type: " + e->fuse_path.string());
}

// A failure inside the rename transaction that already has its errno: rolls the transaction back.
struct RenameAborted : std::runtime_error {
    int rc;
    RenameAborted(const int code, const std::string& what) : std::runtime_error(what), rc(code) {}
};

// rename(2)'s rules for replacing `target` with `source`; 0 when it may.
int replaceRefusal(const std::shared_ptr<Entry>& source, const std::shared_ptr<Entry>& target) {
    if (!target->parent_id) return -EBUSY;  // a vault root
    if (source->isDirectory()) {
        if (!target->isDirectory()) return -ENOTDIR;
        if (!vh::db::query::fs::Directory::isDirectoryEmpty(target->id)) return -ENOTEMPTY;
        return 0;
    }
    return target->isDirectory() ? -EISDIR : 0;
}

}

int Filesystem::renameImpl(const std::filesystem::path& oldPath,
                           const std::filesystem::path& newPath,
                           const std::shared_ptr<rbac::identities::User>& user,
                           std::shared_ptr<Engine> engine,
                           const RenameMode mode,
                           const ChangeAuthorizer& authorize) {
    std::scoped_lock lock(mutex_);
    // A user's check on what the rename moves, against the tree as the rename finds it (ChangeAuthorizer).
    if (authorize) authorize();
    RenameJournal journal;

    try {
        log::Registry::fs()->debug("[Filesystem::rename] Renaming {} to {}", oldPath.string(), newPath.string());

        if (!storageManager_) {
            log::Registry::fs()->error("[Filesystem::rename] StorageManager is not initialized");
            return -EIO;
        }

        if (oldPath == newPath)
            return 0;

        const auto& cache = runtime::Deps::get().fsCache;
        const auto entry = cache->getEntry(oldPath);
        if (!entry) {
            log::Registry::fs()->error(
                "[Filesystem::rename] Source entry not found: {}",
                oldPath.string());
            return -ENOENT;
        }

        if (!engine)
            engine = storageManager_->resolveStorageEngine(oldPath);

        if (!engine) {
            log::Registry::fs()->error(
                "[Filesystem::rename] No storage engine found for source path: {}",
                oldPath.string());
            return -ENOENT;
        }
        if (filesystemMirrorRefused(engine, "rename")) {
            return -EROFS;
        }

        const auto toEngine = storageManager_->resolveStorageEngine(newPath);
        if (!toEngine) {
            log::Registry::fs()->error(
                "[Filesystem::rename] No storage engine found for destination path: {}",
                newPath.string());
            return -ENOENT;
        }

        if (toEngine->vault->id != engine->vault->id) {
            log::Registry::fs()->error(
                "[Filesystem::rename] Cross-vault rename not supported: {} -> {}",
                oldPath.string(),
                newPath.string());
            return -EXDEV;
        }

        if (entry->isDirectory() && !entry->parent_id) {
            log::Registry::fs()->error("[Filesystem::rename] Cannot rename root directory: {}", oldPath.string());
            return -EBUSY;
        }

        if (isWithin(newPath, oldPath)) return -EINVAL;  // a folder into itself

        const auto destParent = cache->getEntry(resolveParent(newPath));
        if (!destParent || !destParent->isDirectory()) {
            log::Registry::fs()->error(
                "[Filesystem::rename] Parent directory does not exist: {}",
                resolveParent(newPath).string());
            return destParent ? -ENOTDIR : -ENOENT;
        }

        // An existing destination: refused, or replaced the way rename(2) replaces it.
        const auto replaced = cache->getEntry(newPath);
        if (replaced && replaced->id == entry->id) return 0;
        if (replaced) {
            if (mode != RenameMode::Replace) return -EEXIST;
            if (const auto refusal = replaceRefusal(entry, replaced)) return refusal;
        }

        // Everything under a directory moves with it, shallowest first so each child's new parent is known.
        std::vector<std::shared_ptr<Entry>> descendants;
        if (entry->isDirectory()) {
            descendants = cache->listDir(entry->id, true);
            std::ranges::stable_sort(descendants, {}, [](const std::shared_ptr<Entry>& e) {
                return std::ranges::distance(e->fuse_path.begin(), e->fuse_path.end());
            });
        }

        const auto moved = cloneEntry(entry);
        std::vector<std::pair<std::filesystem::path, std::shared_ptr<Entry>>> renamed;  // old FUSE path -> new entry
        std::optional<unsigned int> previousParentId;

        // A replaced file goes to the trash with its content, which is a generation local versioning keeps too (an
        // editor's save is an overwrite): staged under its content lock, from its row as it is now, like every other
        // capture, and recorded in the rename's transaction.
        std::unique_lock<std::mutex> replacedLock;
        std::optional<recovery::local::versions::Pending> keptReplaced;
        std::optional<vh::trash::Hold> heldReplaced;
        if (replaced && !replaced->isDirectory() && !replaced->isSymlink() && engine) {
            replacedLock = std::unique_lock(contentWriteMutex(replaced->id));
            const auto current = db::query::fs::File::getFileById(replaced->id);
            if (!current) throw RenameAborted(-ENOENT, "the destination is gone: " + newPath.string());
            keptReplaced.emplace(recovery::local::versions::asVersion(
                *engine, *current, recovery::local::Reason::Overwrite,
                {.actor = user ? std::make_optional(user->id) : std::nullopt}));
            heldReplaced.emplace(vh::trash::Hold::stage(*engine, *current, {.cause = "replaced", .by_program = true}));
        }

        db::Transactions::exec("Filesystem::rename", [&](pqxx::work& txn) {
            renamed.clear();
            std::vector<uint8_t> buffer;

            if (replaced) {
                if (replaced->isDirectory()) {
                    if (!db::query::fs::Directory::deleteEmptyDirectory(txn, replaced->id))
                        throw RenameAborted(-ENOTEMPTY, "destination folder is not empty: " + newPath.string());
                } else if (replaced->isSymlink()) {
                    db::query::fs::Symlink::deleteSymlink(txn, replaced->id);
                } else {
                    const auto uid = user ? std::optional<unsigned int>(user->id) : std::nullopt;
                    if (keptReplaced) keptReplaced->attach(txn);
                    if (!entry->isDirectory()) {
                        db::query::fs::LocalSpace::passPin(txn, replaced->id, entry->id);
                        db::query::share::Package::passEntry(txn, replaced->id, entry->id);
                    }
                    heldReplaced->trash(txn, uid);
                }
            }

            // The subtree totals the entry carries to its ancestors, taken before anything changes (#158).
            const auto totals = db::query::fs::Directory::subtreeTotalsOf(txn, entry->id);
            const auto oldParentId = db::query::fs::Directory::parentIdOf(txn, entry->id);
            const auto stored = db::query::fs::LocalSpace::beforeMove(txn, engine->vault->id, entry->id);

            if (const auto rc = handleRename({
                    .from = oldPath,
                    .to = newPath,
                    .buffer = buffer,
                    .user = user,
                    .engine = engine,
                    .entry = moved,
                    .parent = destParent,
                    .journal = journal,
                    .txn = txn
                }); rc != 0)
                throw RenameAborted(rc, "could not rename " + oldPath.string());
            renamed.emplace_back(oldPath, moved);
            // A file that replaced another one has its place's setting by now (passPin).
            if (stored) db::query::fs::LocalSpace::afterMove(txn, entry->id, *stored, replaced && !entry->isDirectory());

            std::unordered_map<std::string, std::shared_ptr<Entry>> byNewPath{{newPath.string(), moved}};
            for (const auto& item : descendants) {
                buffer.clear();
                const auto child = cloneEntry(item);
                const auto to = updateSubdirPath(oldPath, newPath, item->fuse_path);
                const auto parentIt = byNewPath.find(resolveParent(to).string());
                if (parentIt == byNewPath.end())
                    throw RenameAborted(-EIO, "no renamed parent for " + item->fuse_path.string());

                if (const auto rc = handleRename({
                        .from = item->fuse_path,
                        .to = to,
                        .buffer = buffer,
                        .user = user,
                        .engine = engine,
                        .entry = child,
                        .parent = parentIt->second,
                        .journal = journal,
                        .txn = txn
                    }); rc != 0)
                    throw RenameAborted(rc, "could not rename " + item->fuse_path.string());
                renamed.emplace_back(item->fuse_path, child);
                if (child->isDirectory()) byNewPath.emplace(to.string(), child);
            }

            if (totals)
                db::query::fs::Directory::shiftSubtreeTotals(
                    txn, oldParentId, db::query::fs::Directory::parentIdOf(txn, entry->id), *totals);
            previousParentId = oldParentId;
        });

        // Committed: nothing below may undo it.
        if (entry->isDirectory()) db::query::fs::DirectoryTier::changed();   // (a replaced folder is one, too)
        journal.moved.clear();
        journal.created.clear();
        if (keptReplaced) keptReplaced->committed();
        if (heldReplaced) heldReplaced->committed();

        const auto removeBacking = [](const std::filesystem::path& p, const bool recursive) {
            std::error_code ec;
            if (recursive) std::filesystem::remove_all(p, ec);
            else std::filesystem::remove(p, ec);
            if (ec)
                log::Registry::fs()->warn("[Filesystem::rename] Renamed, but could not remove {}: {}", p.string(),
                                          ec.message());
        };

        // A file that wasn't on this disk may have been fetched to its old place meanwhile (CloudEngine::hydrateNow looks at
        // the row again after it stored one; whichever of the two comes second moves it).
        const auto bringAlong = [](const std::filesystem::path& from, const std::filesystem::path& to) {
            std::error_code ec;
            if (from == to || !std::filesystem::is_regular_file(std::filesystem::symlink_status(from, ec)) ||
                std::filesystem::exists(to, ec))
                return;
            std::filesystem::create_directories(to.parent_path(), ec);
            std::filesystem::rename(from, to, ec);
        };
        if (std::dynamic_pointer_cast<storage::CloudEngine>(engine)) {
            if (!entry->isDirectory()) bringAlong(entry->backing_path, moved->backing_path);
            for (std::size_t i = 0; i < descendants.size() && i + 1 < renamed.size(); ++i)
                if (!descendants[i]->isDirectory())
                    bringAlong(descendants[i]->backing_path, renamed[i + 1].second->backing_path);
        }

        // Whatever is left at the old place: a folder's emptied tree (a moved file or symlink is no longer there).
        if (moved->backing_path != entry->backing_path) removeBacking(entry->backing_path, true);

        if (replaced) {
            removeBacking(replaced->backing_path, false);
            // The file id ended with the trash: drop its sealed derived artifacts, as unlink does.
            if (!replaced->isDirectory() && !replaced->isSymlink()) engine->purgeDerivedArtifacts(replaced->id);
            cache->evictPath(newPath);
        }

        for (const auto& [from, item] : renamed) cache->evictPath(from);
        for (const auto& [from, item] : renamed) cache->cacheEntry(item);  // also refreshes new parent chains
        if (previousParentId) cache->refreshDirStats(*previousParentId);
        if (replaced && replaced->parent_id) cache->refreshDirStats(static_cast<unsigned int>(*replaced->parent_id));

        log::Registry::fs()->debug("[Filesystem::rename] Successfully renamed {} to {}{}", oldPath.string(),
                                   newPath.string(), replaced ? " (replaced)" : "");
        return 0;
    } catch (const RenameAborted& ex) {
        journal.rollback();
        log::Registry::fs()->error("[Filesystem::rename] {} -> {}: {}", oldPath.string(), newPath.string(), ex.what());
        return ex.rc;
    } catch (const std::bad_alloc& ex) {
        journal.rollback();
        log::Registry::fs()->error(
            "[Filesystem::rename] Out of memory renaming {} -> {}: {}",
            oldPath.string(),
            newPath.string(),
            ex.what());
        return -ENOMEM;
    } catch (const std::filesystem::filesystem_error& ex) {
        journal.rollback();
        log::Registry::fs()->error(
            "[Filesystem::rename] Filesystem error renaming {} -> {}: {}",
            oldPath.string(),
            newPath.string(),
            ex.what());
        return ex.code() ? -ex.code().value() : -EIO;
    } catch (const std::exception& ex) {
        journal.rollback();
        log::Registry::fs()->error(
            "[Filesystem::rename] Failed to rename {} -> {}: {}",
            oldPath.string(),
            newPath.string(),
            ex.what());
        return -EIO;
    } catch (...) {
        journal.rollback();
        log::Registry::fs()->error(
            "[Filesystem::rename] Unknown failure renaming {} -> {}",
            oldPath.string(),
            newPath.string());
        return -EIO;
    }
}

// Moves one entry (a private copy, see RenameContext) inside the rename's transaction. Exceptions propagate: the
// caller rolls the transaction and ctx.journal back.
int Filesystem::handleRename(const RenameContext& ctx) {
    const auto& entry = ctx.entry;
    if (!entry || !ctx.parent) {
        log::Registry::fs()->error("[Filesystem::handleRename] Null entry or parent for {} -> {}", ctx.from.string(),
                                   ctx.to.string());
        return -EINVAL;
    }

    const auto oldBackingPath = entry->backing_path;
    // A mirror's file whose contents have not arrived yet (mirror_content_pending): the move is the row's alone; the
    // bytes are linked wherever the file is when they come (the receive path reads the row then).
    bool contentsPending = false;
    if (!symlinkStatusExists(oldBackingPath) && !entry->isDirectory() && !entry->isSymlink() && entry->vault_id &&
        vh::mirror::access::held(static_cast<uint32_t>(*entry->vault_id)))
        if (const auto f = std::static_pointer_cast<File>(entry); f->object_uid)
            contentsPending = db::query::mirror::PendingContents::get(static_cast<uint32_t>(*entry->vault_id),
                                                                      *f->object_uid)
                                  .has_value();
    // A file whose content is only in the vault's buckets (freed, or never fetched): under opaque_v1 its object isn't named
    // after its path, so the move is the row's alone. (Where objects are named after paths, the content has to be here to
    // be sent again under the new one, and the rename is refused below.)
    const auto cloud = std::dynamic_pointer_cast<storage::CloudEngine>(ctx.engine);
    const bool rowAlone = cloud && cloud->opaqueLayout() && !entry->isDirectory() && !entry->isSymlink();
    if (rowAlone && !symlinkStatusExists(oldBackingPath)) contentsPending = true;
    // A directory a restore or an apply created has no backing directory until something is stored in it (the drill:
    // moving an empty restored folder failed with ENOENT); the destination's is created below.
    if (!symlinkStatusExists(oldBackingPath) && !entry->isDirectory() && !contentsPending) {
        log::Registry::fs()->error(
            "[Filesystem::handleRename] Source backing path does not exist: {}",
            oldBackingPath.string());
        return -ENOENT;
    }

    if (entry->id == 0) {
        const auto e = runtime::Deps::get().fsCache->getEntry(entry->fuse_path);
        entry->id = e ? e->id : 0;
    }

    const auto oldVaultPath = entry->path;

    entry->name = ctx.to.filename();
    entry->path = ctx.engine->fusePathToVaultPath(ctx.to);
    entry->fuse_path = ctx.to;
    entry->parent_id = ctx.parent->id;
    entry->last_modified_by = userIdFor(ctx.user);
    entry->updated_at = std::time(nullptr);
    entry->backing_path = ctx.parent->backing_path / entry->base32_alias;

    if (entry->isDirectory()) {
        if (std::filesystem::create_directories(entry->backing_path))
            ctx.journal.created.push_back(entry->backing_path);
    } else if (contentsPending) {
        // Nothing on this disk to move yet.
        if (std::filesystem::create_directories(entry->backing_path.parent_path()))
            ctx.journal.created.push_back(entry->backing_path.parent_path());
    } else if (entry->isSymlink() || canFastPath(entry, ctx.engine)) {
        // Within a vault the bytes only move (see canFastPath).
        if (entry->backing_path != oldBackingPath) {
            std::error_code ec;
            std::filesystem::rename(oldBackingPath, entry->backing_path, ec);
            if (!ec) ctx.journal.moved.emplace_back(oldBackingPath, entry->backing_path);
            else if (!rowAlone || symlinkStatusExists(oldBackingPath))   // otherwise it was freed a moment ago
                throw std::filesystem::filesystem_error("rename", oldBackingPath, entry->backing_path, ec);
        }
    } else {
        const auto f = std::static_pointer_cast<File>(entry);
        auto buffer = ctx.buffer;

        if (!f->encryption_iv.empty()) buffer = decrypt_file_to_memory(ctx.engine->vault->id, oldVaultPath, ctx.engine);
        else buffer = readFileToVector(oldBackingPath);

        // Replaced by rename, never written in place (the old backing path may be this one, and a retained
        // generation may share its inode).
        ctx.journal.created.push_back(entry->backing_path);
        if (buffer.empty()) {
            writeFileAtomic(entry->backing_path, {});

            if (!std::filesystem::exists(entry->backing_path)) {
                log::Registry::fs()->error(
                    "[Filesystem::handleRename] Failed to create real file at: {}",
                    log::file(entry->id, entry->backing_path));
                return -EIO;
            }
        } else {
            const auto ciphertext = ctx.engine->encryptionManager->encrypt(buffer, f);
            if (ciphertext.empty()) {
                log::Registry::fs()->error(
                    "[Filesystem::handleRename] Encryption failed for file: {}",
                    oldBackingPath.string());
                return -EIO;
            }

            writeFileAtomic(entry->backing_path, ciphertext);

            f->size_bytes = buffer.size();  // the plaintext size, as everywhere else
            f->mime_type = Magic::get_mime_type_from_buffer(buffer);
            f->content_hash = hash::blake2b(entry->backing_path);

            if (f->size_bytes > 0)
                preview::render::enqueueThumbnails(ctx.engine, f, buffer);

            updateFile(ctx.txn, f);
        }
    }

    updateFSEntry(ctx.txn, entry);

    log::Registry::fs()->debug("[Filesystem::handleRename] Renamed {} to {}", ctx.from.string(), ctx.to.string());
    return 0;
}

Filesystem::AtRestRepair Filesystem::repairAtRest(const std::shared_ptr<Engine>& engine) {
    AtRestRepair result;
    if (!engine || !engine->vault || !engine->encryptionManager) return result;

    const auto& cache = runtime::Deps::get().fsCache;
    std::set<unsigned int> touchedParents;

    for (const auto& listed : db::query::fs::File::listFilesInDir(engine->vault->id, "/", true)) {
        try {
            // By inode: a miss loads and caches the entry (with its backing path) without the by-id miss warning.
            if (!listed->inode) continue;
            const auto entry = std::dynamic_pointer_cast<File>(cache->getEntry(static_cast<vh::fs::Inode>(*listed->inode)));
            if (!entry || !entry->inode) continue;
            if (fuse::WorkingCopies::instance().openSize(*entry->inode)) continue;

            std::error_code ec;
            if (!std::filesystem::is_regular_file(entry->backing_path, ec)) continue;
            const auto onDisk = std::filesystem::file_size(entry->backing_path);

            if (entry->encryption_iv.empty()) {
                if (onDisk == 0) continue;

                const auto staged = std::make_shared<File>(*entry);
                const auto sealed = entry->backing_path.parent_path() /
                                    (entry->backing_path.filename().string() + ".vh-seal-" + generate_random_suffix(8));
                try {
                    engine->encryptionManager->encryptFileToFile(entry->backing_path, sealed, staged);
                    std::filesystem::rename(sealed, entry->backing_path);
                } catch (...) {
                    std::filesystem::remove(sealed, ec);
                    throw;
                }
                entry->encryption_iv = staged->encryption_iv;
                entry->encrypted_with_key_version = staged->encrypted_with_key_version;
                entry->size_bytes = onDisk;
                entry->content_hash = hash::blake2b(entry->backing_path);
                ++result.encrypted;
            } else {
                // The plaintext size the stored bytes hold in the row's format (legacy GCM: minus the tag; VHF1: the
                // layout's). A size no plaintext seals to is damage, never "corrected" into the row.
                const auto plaintextSize = vh::vault::content::plaintextSizeOf(
                    onDisk, vh::vault::content::formatOf(entry->encryption_iv));
                if (!plaintextSize)
                    throw std::runtime_error(fmt::format("{} stored bytes are no valid {} object", onDisk,
                                                         vh::vault::content::to_string(
                                                             vh::vault::content::formatOf(entry->encryption_iv))));
                if (entry->size_bytes == *plaintextSize) continue;
                entry->size_bytes = *plaintextSize;
                ++result.resized;
            }

            db::query::fs::File::updateFile(entry);
            cache->updateEntry(entry);
            if (entry->parent_id) touchedParents.insert(static_cast<unsigned int>(*entry->parent_id));
        } catch (const std::exception& e) {
            ++result.failed;
            log::Registry::fs()->warn("[Filesystem::repairAtRest] Vault {} file {}: {}",
                                      engine->vault->id, log::file(listed->id, listed->path), e.what());
        }
    }

    for (const auto id : touchedParents) cache->refreshDirStats(id);

    if (result.encrypted || result.resized || result.failed)
        log::Registry::fs()->info(
            "[Filesystem::repairAtRest] Vault {}: encrypted {} plaintext file(s), corrected {} size(s), {} failed",
            engine->vault->id, result.encrypted, result.resized, result.failed);
    return result;
}

// Within a vault a rename only moves the bytes: they stay sealed with the same key and IV, so the files row needs no
// new encryption metadata. Re-encrypting here once turned FUSE-written plaintext into ciphertext the mount then
// served as-is (#173).
bool Filesystem::canFastPath(const std::shared_ptr<Entry>& entry, const std::shared_ptr<Engine>& engine) {
    if (entry->isDirectory()) return false;
    const auto file = std::static_pointer_cast<File>(entry);
    return file->vault_id == engine->vault->id;
}
