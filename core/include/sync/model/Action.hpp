#pragma once

#include "helpers.hpp"
#include "fs/Fwd.hpp"

#include <cstdint>
#include <memory>

namespace vh::sync::model {

enum class ActionType {
    EnsureDirectories,
    Upload,
    Download,
    IndexRemoteOnly,
    DeleteLocal,
    DeleteRemote,
};

struct Action {
    ActionType type{ActionType::EnsureDirectories};
    EntryKey key;
    std::shared_ptr<fs::model::File> local{};
    std::shared_ptr<fs::model::File> remote{};
    bool freeAfterDownload = false; // cache mode hint
    bool relay = false;             // Upload: not on disk, fetched from another of the vault's buckets first
    bool overrules = false;         // Upload: over what somebody else changed in the bucket
    bool changed_here = false;      // the file changed here too, since both sides agreed (or they never did)
    // DeleteRemote of the object under a renamed file's old name: only once this file's upload in the same pass is through.
    uint32_t after_upload_of = 0;
};

struct S3CostEstimate {
    uint64_t list_requests{};
    uint64_t head_requests{};
    uint64_t get_requests{};
    uint64_t put_requests{};
    uint64_t copy_requests{};
    uint64_t delete_requests{};
    uint64_t planned_body_download_bytes{};
    uint64_t planned_upload_bytes{};
    uint64_t remote_index_objects{};
    uint64_t archive_tier_downloads_skipped{};
    uint64_t multipart_retry_requests{};
};

}
