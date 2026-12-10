#pragma once

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string_view>

// The one rule both kinds of copy follow once their link ends (#554, 2026-12-09): opaque copies
// (mirror/opaque/Retention.hpp) and keyed mirrors (mirror/retention/Retention.hpp). Pure.
//
//   - The period is the longer of the key owner's / core's ask and the holding server's own days; none when neither is
//     set. An ask of 0 is off (callers pass nullopt for it); own days of 0 are a zero-length period.
//   - A copy has a discard date only when its clock has started (closed / orphaned), a period applies and its end choice
//     is discard: the start plus the period in days. Otherwise it is held with no deadline.
namespace vh::mirror::retention_rule {

inline constexpr std::string_view kDiscard = "discard";
inline constexpr std::string_view kHold = "hold";
inline constexpr std::time_t kDay = 86400;
inline constexpr uint32_t kMaxDays = 36500;

[[nodiscard]] inline std::optional<uint32_t> effectiveDays(const std::optional<uint32_t> ask,
                                                           const std::optional<uint32_t> own) {
    if (ask && own) return std::max(*ask, *own);
    if (ask) return ask;
    return own;
}

[[nodiscard]] inline std::optional<std::time_t> discardAt(const std::optional<std::time_t> since,
                                                          const std::optional<uint32_t> days,
                                                          const std::string_view atEnd) {
    if (!since || !days || atEnd != kDiscard) return std::nullopt;
    return *since + static_cast<std::time_t>(*days) * kDay;
}

}
