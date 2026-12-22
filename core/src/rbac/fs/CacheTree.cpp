#include "rbac/fs/CacheTree.hpp"

#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"

#include <atomic>
#include <filesystem>
#include <string>
#include <vector>

namespace vh::rbac::fs::cache_tree {

namespace {

using Action = permission::vault::FilesystemAction;
using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;

std::atomic<uint64_t>& walkCount() {
    static std::atomic<uint64_t> count{0};
    return count;
}

[[nodiscard]] std::vector<tree::Node> nodesOf(const std::vector<EntryPtr>& entries) {
    std::vector<tree::Node> out;
    out.reserve(entries.size());
    for (const auto& e : entries)
        if (e) out.push_back(nodeOf(*e));
    return out;
}

}

tree::Judge forAccount(const std::shared_ptr<rbac::identities::User>& user, const uint32_t vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vaultId) : nullptr;
    tree::Judge judge;
    judge.allows = [user, engine, vaultId](const Action action, const std::string& path, const bool exists,
                                           const bool isDirectory) {
        if (!user || !engine) return false;
        const resolver::vault::QuietFilesystemDenials quiet;
        const std::filesystem::path vaultPath(path);
        const auto fusePath = engine->vaultPathToFusePath(vaultPath);
        if (!exists)
            return resolver::Vault::has<Action>({.user = user, .permission = action, .vault_id = vaultId,
                                                 .path = fusePath});
        // An entry of this kind at this path (where it is, or where a change would put it): the evaluator reads only
        // its path and kind.
        EntryPtr probe = isDirectory ? EntryPtr(std::make_shared<vh::fs::model::Directory>())
                                     : EntryPtr(std::make_shared<vh::fs::model::File>());
        probe->vault_id = static_cast<int32_t>(vaultId);
        probe->path = vaultPath;
        probe->fuse_path = fusePath;
        probe->name = vaultPath.filename().string();
        return resolver::Vault::has<Action>({.user = user, .permission = action, .vault_id = vaultId,
                                             .entry = probe});
    };
    judge.rulesMayReach = [user, vaultId](const std::string& path) {
        return visibility::overridesMayReach(user, vaultId, std::filesystem::path(path));
    };
    return judge;
}

tree::Tree over(const std::shared_ptr<storage::Engine>& engine) {
    const auto entryAt = [engine](const std::string& path) -> EntryPtr {
        if (!engine) return nullptr;
        return runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath(std::filesystem::path(path)));
    };
    tree::Tree t;
    t.at = [entryAt](const std::string& path) -> std::optional<tree::Node> {
        if (path == "/") return tree::Node{.path = "/", .isDirectory = true};
        const auto entry = entryAt(path);
        if (!entry) return std::nullopt;
        return nodeOf(*entry);
    };
    t.children = [entryAt](const tree::Node& folder) {
        const auto entry = entryAt(folder.path);
        if (!entry) return std::vector<tree::Node>{};
        return nodesOf(runtime::Deps::get().fsCache->listDir(entry->id, false));
    };
    t.below = [entryAt](const tree::Node& folder) {
        const auto entry = entryAt(folder.path);
        if (!entry) return std::vector<tree::Node>{};
        walkCount().fetch_add(1, std::memory_order_relaxed);
        return nodesOf(runtime::Deps::get().fsCache->listDir(entry->id, true));
    };
    return t;
}

std::string pathOf(const std::filesystem::path& vaultPath) {
    auto path = vaultPath.lexically_normal().string();
    if (path.size() > 1 && path.ends_with('/')) path.pop_back();  // "/a/b/"
    if (path.empty()) path = "/";
    return path;
}

tree::Node nodeOf(const vh::fs::model::Entry& entry) {
    return {.path = pathOf(entry.path), .isDirectory = entry.isDirectory()};
}

uint64_t walksForTesting() noexcept { return walkCount().load(std::memory_order_relaxed); }

}
