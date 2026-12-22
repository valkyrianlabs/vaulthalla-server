#include "sync/tasks/Baseline.hpp"

#include "db/query/sync/Conflict.hpp"
#include "log/Registry.hpp"

namespace vh::sync::tasks {

void recordBaseline(const vault::model::RemoteRef remote, const model::Baseline& baseline) noexcept {
    if (remote.vault_id == 0 || !baseline.file_id) return;
    try {
        db::query::sync::Conflict::upsertBaseline(remote, baseline);
    } catch (const std::exception& e) {
        log::Registry::sync()->warn("[SyncTask] Could not record the sync baseline of file {} in vault {}: {}",
                                    baseline.file_id, remote.vault_id, e.what());
    }
}

}
