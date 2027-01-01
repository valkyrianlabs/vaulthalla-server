#pragma once

#include "diag/Failure.hpp"

#include <atomic>
#include <cstdint>
#include <ctime>
#include <exception>
#include <optional>
#include <string>

namespace vh::sync::model {

struct ScopedOp {
    uint64_t size_bytes{};
    std::time_t timestamp_begin{};
    std::time_t timestamp_end{};
    bool success{};
    bool not_done{};      // never tried, or put off: the pass stopped at a limit or waits, and a later one does it. No failure.
    bool cut_off{};       // not done because somebody stopped the pass while it ran
    std::string error{};  // why it failed, as thrown
    std::optional<diag::Failure> failure{};   // the same as data
    std::atomic<bool> ended{};   // set last, by stop(): the rest may be read by another thread from then on

    void start();
    void start(uint64_t size_bytes);
    void failed(const std::exception& e, diag::Stage at);   // at: the operation's own step
    void cutOff() { not_done = cut_off = true; }
    void stop();
    [[nodiscard]] uint64_t duration_ms() const;
};

}
