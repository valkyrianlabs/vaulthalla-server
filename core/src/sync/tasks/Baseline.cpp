#include "sync/tasks/Baseline.hpp"

#include "db/query/sync/Conflict.hpp"
#include "db/encoding/u8.hpp"
#include "fs/model/Path.hpp"
#include "log/Registry.hpp"
#include "storage/CloudEngine.hpp"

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

model::Baseline at(const storage::CloudEngine& engine, model::Baseline baseline, const std::filesystem::path& path) {
    if (!engine.opaqueLayout()) baseline.object_key = db::encoding::to_utf8_string(fs::model::makeAbsolute(path).u8string());
    return baseline;
}

}
