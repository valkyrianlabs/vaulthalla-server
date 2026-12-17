#include "rbac/fs/Subtree.hpp"

#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "rbac/fs/Placement.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"

#include <array>
#include <atomic>
#include <vector>

namespace vh::rbac::fs::subtree {

namespace {

std::atomic<uint64_t>& walkCount() {
    static std::atomic<uint64_t> count{0};
    return count;
}

// The entries below `folder`, from one cached subtree listing.
[[nodiscard]] std::vector<EntryPtr> below(const EntryPtr& folder) {
    walkCount().fetch_add(1, std::memory_order_relaxed);
    return runtime::Deps::get().fsCache->listDir(folder->id, true);
}

// A name inside `folder` standing for "any entry there": with no path rule reaching the subtree, the evaluator judges
// every entry in it by the base permissions of its kind alone (rbac::fs::visibility's probes use the same reasoning).
[[nodiscard]] std::filesystem::path probeIn(const std::filesystem::path& folder) {
    return folder / ".vh-subtree-probe";
}

// Where an entry below `from` is once `from` sits at `to`.
[[nodiscard]] std::filesystem::path placed(const vh::fs::model::Entry& entry, const std::filesystem::path& from,
                                           const std::filesystem::path& to) {
    return to / entry.path.lexically_relative(from);
}

using Reading = std::array<Action, 3>;

[[nodiscard]] const Reading& readingActions(const bool isDirectory) {
    static constexpr Reading folder{Action::List, Action::Read, Action::Lookup};
    static constexpr Reading file{Action::Preview, Action::Read, Action::Lookup};
    return isDirectory ? folder : file;
}

[[nodiscard]] bool opens(const Judge& judge, const bool isDirectory, const std::filesystem::path& now,
                         const std::filesystem::path& then) {
    for (const auto action : readingActions(isDirectory))
        if (!judge.allows(action, now, true, isDirectory) && judge.allows(action, then, true, isDirectory)) return true;
    return false;
}

}

Judge forAccount(const std::shared_ptr<rbac::identities::User>& user, const uint32_t vaultId) {
    const auto& manager = runtime::Deps::get().storageManager;
    const auto engine = manager ? manager->getEngine(vaultId) : nullptr;
    Judge judge;
    judge.allows = [user, engine, vaultId](const Action action, const std::filesystem::path& vaultPath,
                                           const bool exists, const bool isDirectory) {
        if (!user || !engine) return false;
        const resolver::vault::QuietFilesystemDenials quiet;
        const auto fusePath = engine->vaultPathToFusePath(vaultPath);
        if (!exists)
            return resolver::Vault::has<Action>({.user = user, .permission = action, .vault_id = vaultId,
                                                 .path = fusePath});
        // An entry of this kind at this path (where it is, or where a move would put it): the evaluator reads only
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
    judge.rulesMayReach = [user, vaultId](const std::filesystem::path& vaultPath) {
        return visibility::overridesMayReach(user, vaultId, vaultPath);
    };
    return judge;
}

namespace {

[[nodiscard]] bool allowsWithLookup(const Judge& judge, const Action action, const std::filesystem::path& path,
                                    const bool isDirectory) {
    return judge.allows(action, path, true, isDirectory) && judge.allows(Action::Lookup, path, true, isDirectory);
}

}

bool settledByKind(const Judge& judge, const EntryPtr& folder, const Action action) {
    if (!folder || !folder->isDirectory()) return true;
    if (judge.rulesMayReach(folder->path)) return false;
    const auto probe = probeIn(folder->path);
    return allowsWithLookup(judge, action, probe, true) && allowsWithLookup(judge, action, probe, false);
}

bool allBelowAllow(const Judge& judge, const EntryPtr& folder, const Action action) {
    if (settledByKind(judge, folder, action)) return true;
    for (const auto& entry : below(folder))
        if (entry && !allowsWithLookup(judge, action, entry->path, entry->isDirectory())) return false;
    return true;
}

bool opensNothing(const Judge& judge, const EntryPtr& entry, const std::filesystem::path& to) {
    if (!entry) return true;
    const auto& from = entry->path;
    // Judged by kind alone at both places: the same answers, nothing opens.
    if (!judge.rulesMayReach(from) && !judge.rulesMayReach(to)) return true;
    if (opens(judge, entry->isDirectory(), from, to)) return false;
    if (!entry->isDirectory()) return true;
    for (const auto& child : below(entry))
        if (child && opens(judge, child->isDirectory(), child->path, placed(*child, from, to))) return false;
    return true;
}

bool allBelowPlaceable(const Judge& judge, const EntryPtr& folder, const std::filesystem::path& to) {
    if (!folder || !folder->isDirectory()) return true;
    if (!judge.rulesMayReach(to)) {
        const auto probe = probeIn(to);
        if (judge.allows(Action::Touch, probe, false, true) && judge.allows(Action::Write, probe, false, false))
            return true;
    }
    for (const auto& entry : below(folder))
        if (entry && !judge.allows(placement::createAction(*entry), placed(*entry, folder->path, to), false,
                                   entry->isDirectory()))
            return false;
    return true;
}

uint64_t walksForTesting() noexcept { return walkCount().load(std::memory_order_relaxed); }

}
