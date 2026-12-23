#pragma once

#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <unordered_map>

// trash_remote_purge (migration 204): which buckets are done with a trashed file. A bucket is done when it has deleted
// the object and published a manifest without it; the trash row ends when every bucket is.
namespace vh::db::query::sync {

class TrashPurge {
public:
    // The trashed files whose object the remote has deleted, and whether that is published.
    [[nodiscard]] static std::unordered_map<uint32_t, bool> deletedIn(RemoteRef remote);
    static void noteDeleted(RemoteRef remote, uint32_t trashId);
    // The remote published its index as it is now: without the object of every file it has deleted.
    static void notePublished(RemoteRef remote);
    // Ends the trash rows every remote of the vault is done with.
    static void finish(uint32_t vaultId);
};

}
