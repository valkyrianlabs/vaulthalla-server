#pragma once

#include <memory>
#include <string>
#include <vector>
#include "sync/Fwd.hpp"

namespace vh::db::query::sync {

class Policy {
    using PolicyPtr = std::shared_ptr<vh::sync::model::Policy>;

public:
    static void addSync(const PolicyPtr& sync);
    static void updateSync(const PolicyPtr& sync);
    static void deleteSync(unsigned int syncId);
    static void deleteSyncbyVaultId(unsigned int vaultId);
    static PolicyPtr getSync(unsigned int vaultId);
    // Somebody has seen what a waiting mirror does to its bucket (rsync.mirror_hold): it is one like any other now. False when
    // it doesn't wait for `hold` any more.
    static bool confirmMirror(unsigned int vaultId, const std::string& hold);
    // Vaults whose mirror waits, and what for.
    struct Waiting {
        unsigned int vault_id{};
        std::string hold;
    };
    static std::vector<Waiting> mirrorsWaiting();
    static void reportSyncStarted(unsigned int syncId);
    static void reportSyncSuccess(unsigned int syncId);
};

}
