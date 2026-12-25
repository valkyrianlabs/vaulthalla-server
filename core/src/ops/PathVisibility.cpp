#include "ops/PathVisibility.hpp"

#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Symlink.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "vault/model/Vault.hpp"

#include <filesystem>
#include <utility>

namespace vh::ops {

PathVisibility::PathVisibility(Actor actor, std::shared_ptr<storage::Engine> engine)
    : actor_(std::move(actor)), engine_(std::move(engine)) {
    const auto root = runtime::Deps::get().fsCache->getEntry(engine_->vaultPathToFusePath("/"));
    whole_ = root && rbac::fs::visibility::seesWholeSubtree(actor_, root);
}

bool PathVisibility::sees(const std::string_view entryType, const uint32_t entryId, const std::optional<uint32_t> parentId,
                          const std::string& path) const {
    if (whole_) return true;
    std::shared_ptr<vh::fs::model::Entry> probe;
    if (entryType == "directory") probe = std::make_shared<vh::fs::model::Directory>();
    else if (entryType == "symlink") probe = std::make_shared<vh::fs::model::Symlink>();
    else probe = std::make_shared<vh::fs::model::File>();
    probe->id = entryId;
    probe->vault_id = static_cast<int32_t>(engine_->vault->id);
    if (parentId) probe->parent_id = static_cast<int32_t>(*parentId);
    probe->name = std::filesystem::path(path).filename().string();
    probe->path = path;
    probe->fuse_path = engine_->vaultPathToFusePath(path);
    return rbac::fs::visibility::canLookup(actor_, probe);
}

}
