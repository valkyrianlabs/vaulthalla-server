#include "stats/model/DbCounterHistory.hpp"

#include <iterator>

namespace vh::stats::model {

namespace {

constexpr std::uint64_t kCounterSampleSeconds = 60;
constexpr std::uint64_t kCounterHistorySeconds = 26 * 3600;

bool countersWentDown(const DbCounterSample& from, const DbCounterSample& to) {
    return to.deadlocks < from.deadlocks || to.tempBytes < from.tempBytes ||
           (from.hasBlocks && to.hasBlocks && (to.blocksHit < from.blocksHit || to.blocksRead < from.blocksRead));
}

}

std::optional<DbCounterHistory::Increase> DbCounterHistory::increase(const DbCounterSample& now,
                                                                    const std::uint64_t windowSeconds,
                                                                    const bool blocks) const {
    // The newest sample from before the window stands for its start, unless it is much older (the daemon was off): then
    // the first one inside does.
    const auto start = now.at > windowSeconds ? now.at - windowSeconds : 0;
    const auto earliest = start > windowSeconds / 12 ? start - windowSeconds / 12 : 0;

    std::vector<const DbCounterSample*> walk;
    for (const auto& sample : samples_) {
        if (sample.at < earliest || (blocks && !sample.hasBlocks)) continue;
        if (sample.at >= now.at) break;
        if (sample.at <= start) walk.clear();
        walk.push_back(&sample);
    }
    if (walk.empty()) return std::nullopt;
    walk.push_back(&now);

    Increase out;
    for (std::size_t i = 1; i < walk.size(); ++i) {
        const auto& from = *walk[i - 1];
        const auto& to = *walk[i];
        const bool reset = countersWentDown(from, to);
        // Two reads that crossed look like a reset by a few blocks, and would count everything since the last one as new.
        // A real reset is still there in the next sample, a minute on.
        if (reset && to.at - from.at < kCounterSampleSeconds) continue;
        const auto grown = [reset](const std::uint64_t before, const std::uint64_t after) {
            return reset ? after : after - before;
        };
        out.deadlocks += grown(from.deadlocks, to.deadlocks);
        out.tempBytes += grown(from.tempBytes, to.tempBytes);
        if (!blocks) continue;
        out.blocksHit += grown(from.blocksHit, to.blocksHit);
        out.blocksRead += grown(from.blocksRead, to.blocksRead);
    }
    return out;
}

void DbCounterHistory::observe(const DbCounterSample& sample) {
    if (!samples_.empty() && sample.at < samples_.back().at + kCounterSampleSeconds) {
        // PostgreSQL's clock was set back: samples from the future would never be reached.
        while (!samples_.empty() && samples_.back().at > sample.at + kCounterSampleSeconds) samples_.pop_back();
        if (!samples_.empty() && sample.at < samples_.back().at + kCounterSampleSeconds) return;
    }
    samples_.push_back(sample);
    while (samples_.front().at + kCounterHistorySeconds < sample.at) samples_.pop_front();
}

void DbCounterHistory::seed(const std::vector<DbCounterSample>& older) {
    const auto before = samples_.empty() ? std::optional<std::uint64_t>{} : samples_.front().at;
    auto at = samples_.begin();
    for (const auto& sample : older) {
        if (before && sample.at >= *before) break;
        at = std::next(samples_.insert(at, sample));
    }
}

}
