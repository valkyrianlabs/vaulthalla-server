#include "stats/model/SyncTroubles.hpp"

#include "storage/BucketAhead.hpp"

#include <algorithm>
#include <utility>

namespace vh::stats::model {

bool stallHasItsOwnFinding(const std::string_view reason) {
    for (const std::string_view prefix : {std::string_view("bucket_stopped:"),              // system.storage.bucket_stopped
                                          std::string_view(vh::storage::bucket_ahead::kStop),   // system.storage.bucket_ahead
                                          std::string_view("waiting for disk space"),       // system.storage.low_disk
                                          std::string_view("skipped: remote "),             // system.health.remote_read_only, remote_unavailable
                                          std::string_view("manifest_publish_unsupported:"),    // system.health.manifest_unpublishable
                                          std::string_view("bucket_capability_changed:")})      // the same
        if (reason.starts_with(prefix)) return true;
    return reason.ends_with("wait for your decision") ||    // system.storage.files_unsent
           reason.contains("price budget");                 // system.pricing.blocked, which counts them by these words
}

std::string stallReason(const db::query::sync::Event::Stalling& bucket) {
    return bucket.remote_name.empty() ? bucket.reason : bucket.remote_name + ": " + bucket.reason;
}

SyncTroubles SyncTroubles::sorted(std::vector<Runs::Failing> failing, std::vector<Runs::Stalling> stalling) {
    SyncTroubles out{.failing = std::move(failing)};
    for (auto& bucket : stalling) {
        if (std::ranges::contains(out.failing, bucket.vault_id, &Runs::Failing::vault_id)) continue;   // told as failing already
        if (stallHasItsOwnFinding(bucket.reason)) out.told_elsewhere.push_back(bucket.vault_id);
        else out.stalling.push_back(std::move(bucket));
    }
    return out;
}

SyncTroubles SyncTroubles::now(const std::optional<unsigned int> vaultId) {
    return sorted(Runs::vaultsFailing(vaultId), Runs::bucketsStalling(vaultId));
}

}
