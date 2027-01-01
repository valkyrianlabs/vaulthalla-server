#pragma once

#include <chrono>
#include <cstdint>

// How long this process has run, by a clock that setting the time doesn't move.
namespace vh::runtime {

// Set before main() runs.
inline const std::chrono::steady_clock::time_point kProcessStarted = std::chrono::steady_clock::now();

[[nodiscard]] inline std::uint64_t uptimeSeconds(const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now(),
                                                 const std::chrono::steady_clock::time_point started = kProcessStarted) {
    return now <= started ? 0 : static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - started).count());
}

}
