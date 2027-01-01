#pragma once

#include "concurrency/AsyncService.hpp"

#include <chrono>
#include <cstdint>
#include <optional>

namespace vh::db::query::stats { struct SampleBatch; }

namespace vh::stats {

namespace detail { struct RuntimeWindowAccumulator; }

class SnapshotService final : public concurrency::AsyncService {
public:
    SnapshotService();

    // Deletes history past stats_snapshots' retention: snapshots and raw samples after retention_days, each rollup
    // tier after its own rollup_*_retention_days. Runs once a day from runLoop(); public for the tests.
    static void purgeOldSnapshots();

    // Adds the trend operations_failed: what failed since the metric's newest stored sample and before `until` (epoch
    // seconds), so that nothing is counted twice or left out between two samples, or over a restart. Without one, or after
    // a long pause (stats_snapshots.enabled), it looks no further back than an hour and the interval. Public for the tests.
    static void addFailedOperations(db::query::stats::SampleBatch& batch, std::optional<std::uint32_t> vaultId,
                                    std::uint64_t until, std::uint32_t intervalSeconds);

protected:
    void runLoop() override;

private:
    void collectRuntimeSnapshots(detail::RuntimeWindowAccumulator& accumulator);
    void collectVaultSnapshots();

    std::chrono::steady_clock::time_point lastRuntimeCollection_{};
    std::chrono::steady_clock::time_point lastVaultCollection_{};
    std::chrono::steady_clock::time_point lastPurge_{};
};

}
