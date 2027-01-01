#pragma once

#include <atomic>
#include <cstdint>
#include <ctime>
#include <string>

namespace vh::sync::model {

struct ScopedOp {
    uint64_t size_bytes{};
    std::time_t timestamp_begin{};
    std::time_t timestamp_end{};
    bool success{};
    bool not_done{};      // never tried, or put off: the pass stopped at a limit or waits, and a later one does it. No failure.
    std::string error{};  // why it failed, as thrown
    std::atomic<bool> ended{};   // set last, by stop(): the rest may be read by another thread from then on

    void start();
    void start(uint64_t size_bytes);
    void stop();
    [[nodiscard]] uint64_t duration_ms() const;
};

}
