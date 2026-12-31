#pragma once

#include <cstdint>
#include <deque>
#include <optional>
#include <vector>

namespace vh::stats::model {

// pg_stat_database's counters at one moment, by PostgreSQL's clock (Unix seconds).
struct DbCounterSample {
    std::uint64_t at = 0;
    std::uint64_t deadlocks = 0;
    std::uint64_t tempBytes = 0;
    bool hasBlocks = true;   // false: a snapshot stored before the block counters were
    std::uint64_t blocksHit = 0;
    std::uint64_t blocksRead = 0;
};

// The last day of them, one a minute, to tell what a counter grew by from what it has reached. Not synchronized.
class DbCounterHistory {
public:
    struct Increase {
        std::uint64_t deadlocks = 0;
        std::uint64_t tempBytes = 0;
        std::uint64_t blocksHit = 0;
        std::uint64_t blocksRead = 0;
    };

    // What the counters grew by within `windowSeconds` before `now`, or since the first sample in that time; nothing
    // without one. A counter that went down means PostgreSQL's statistics were reset: what it shows was counted since.
    // `blocks`: only samples that have the block counters.
    [[nodiscard]] std::optional<Increase> increase(const DbCounterSample& now, std::uint64_t windowSeconds, bool blocks) const;

    // Kept when the last one is at least a minute old.
    void observe(const DbCounterSample& sample);
    // Samples from before the first one held, oldest first.
    void seed(const std::vector<DbCounterSample>& older);

private:
    std::deque<DbCounterSample> samples_;
};

}
