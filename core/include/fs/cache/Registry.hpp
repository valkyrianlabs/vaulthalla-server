#pragma once

#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <shared_mutex>
#include <filesystem>
#include <vector>
#include "fs/Fwd.hpp"
#include "fs/Inode.hpp"

namespace vh::stats::model { struct CacheStatsSnapshot; struct CacheStats; }

namespace vh::fs::cache {

class Registry {
public:
    Registry();

    [[nodiscard]] std::shared_ptr<fs::model::Entry> getEntry(const std::filesystem::path& absPath);
    [[nodiscard]] std::shared_ptr<fs::model::Entry> getEntry(Inode ino);
    [[nodiscard]] std::shared_ptr<fs::model::Entry> getEntryById(unsigned int id);

    Inode assignInode(const std::filesystem::path& path);
    Inode getOrAssignInode(const std::filesystem::path& path);
    Inode resolveInode(const std::filesystem::path& absPath);
    std::filesystem::path resolvePath(Inode ino);
    void linkPath(const std::filesystem::path& absPath, Inode ino);
    void decrementInodeRef(Inode ino, uint64_t nlookup);

    void cacheEntry(const std::shared_ptr<fs::model::Entry>& entry, bool isFirstSeeding = false);
    void updateEntry(const std::shared_ptr<fs::model::Entry>& entry);
    // Whether something is at this path, cached or not: a miss asks the database (and caches the answer). Files and
    // symlinks below the top level are not cached at startup, so the cache alone can't say that a path is free. Throws
    // when the database can't answer.
    [[nodiscard]] bool entryExists(const std::filesystem::path& absPath);
    std::shared_ptr<fs::model::Entry> getEntryFromInode(Inode ino) const;

    void evictIno(Inode ino);
    void evictId(unsigned int id);
    void evictPath(const std::filesystem::path& path);

    // Drops every cached entry, inode and path of vault `vaultId`, and anything cached under `fuseRoot` (the vault's
    // FUSE root; empty or "/" matches no paths). Used when a vault is removed, renamed or created, so a reused FUSE
    // name never resolves to a deleted vault's entries (#180). Entries re-hydrate from the DB on the next lookup.
    void evictVault(unsigned int vaultId, const std::filesystem::path& fuseRoot);

    // Re-reads the subtree totals of directory `dirId` and its ancestors into the cached entries (fs.dir.list serves
    // them from here) after the database changed them. False when the directory no longer exists.
    bool refreshDirStats(unsigned int dirId);

    std::vector<std::shared_ptr<fs::model::Entry>> listDir(unsigned int parentId, bool recursive = false) const;

    std::shared_ptr<stats::model::CacheStatsSnapshot> stats() const;

    std::string dump() const;

    // Whether the maps agree with each other (a walk of all of them; for tests).
    [[nodiscard]] bool consistent() const;

private:
    mutable std::shared_mutex mutex_;
    std::shared_ptr<stats::model::CacheStats> stats_;
    Inode nextInode_ = 2;
    std::unordered_map<Inode, std::filesystem::path> inodeToPath_;
    std::unordered_map<std::filesystem::path, Inode> pathToInode_;
    std::unordered_map<Inode, std::shared_ptr<fs::model::Entry>> inodeToEntry_;
    struct Filed {
        std::shared_ptr<fs::model::Entry> entry;
        unsigned int id;   // when it was filed: entryPaths_ has the path under this one
    };
    std::unordered_map<std::filesystem::path, Filed> pathToEntry_;
    std::unordered_map<Inode, unsigned int> inodeToId_;
    std::unordered_map<unsigned int, std::shared_ptr<fs::model::Entry>> idToEntry_;
    std::unordered_map<unsigned int, unsigned int> childToParent_;
    std::unordered_map<unsigned int, std::unordered_set<unsigned int>> parentToChildren_;  // inverse of childToParent_

    // The inverses of pathToInode_, pathToEntry_ and inodeToId_, and the vaults' root entries, so that caching, evicting or
    // looking up one entry never walks the whole cache. Callers change cached entries in place (fuse_path in a rename), so
    // what an entry is filed under is only known here, never from the entry. The maps change through the helpers below alone.
    // The paths are the keys of pathToInode_ and of pathToEntry_ (they stay where they are until erased), not copies: a path
    // costs several hundred bytes, and a server may hold millions.
    std::unordered_map<Inode, std::vector<const std::filesystem::path*>> inodePaths_;
    std::unordered_map<unsigned int, std::vector<const std::filesystem::path*>> entryPaths_;
    std::unordered_map<unsigned int, std::vector<Inode>> entryInodes_;
    std::unordered_set<unsigned int> vaultRoots_;

    // All of them: callers hold mutex_ exclusively.
    void setPathInode(const std::filesystem::path& path, Inode ino);
    void dropPathInode(const std::filesystem::path& path);
    void setPathEntry(const std::filesystem::path& path, const std::shared_ptr<fs::model::Entry>& entry);
    void dropPathEntry(const std::filesystem::path& path);
    void setInodeId(Inode ino, unsigned int id);
    void dropInodeId(Inode ino);
    // Everything filed under an inode, with the entries at its paths.
    void dropInode(Inode ino);

    // Keep childToParent_ and parentToChildren_ in step (callers hold mutex_ exclusively).
    void linkChild(unsigned int id, const std::optional<unsigned int>& parentId);
    void unlinkChild(unsigned int id);

    // The entry at `path` from the database (cached on the way), nullptr when there is none. Throws on a database error.
    std::shared_ptr<fs::model::Entry> loadEntry(const std::filesystem::path& path);

    void initRoot();
    // Caches every directory. Files and symlinks below the top level are cached when first looked up.
    void restoreCache();
};

}
