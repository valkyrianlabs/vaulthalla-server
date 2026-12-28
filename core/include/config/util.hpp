#pragma once

#include "log/Rotator.hpp"
#include "units/Size.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>

namespace vh::config {

// Config durations: a non-negative integer followed by s, m, h, d or w ("30s", "5m", "12h", "90d", "2w"); a bare
// integer is seconds. Throws std::invalid_argument on anything else.
inline std::chrono::seconds parseDuration(const std::string& str) {
    if (str.empty()) throw std::invalid_argument("duration cannot be empty");
    const auto last = static_cast<unsigned char>(str.back());
    const bool hasUnit = std::isalpha(last) != 0;
    const auto digits = hasUnit ? str.substr(0, str.size() - 1) : str;
    if (digits.empty() || digits.size() > 9 ||
        !std::ranges::all_of(digits, [](const unsigned char c) { return std::isdigit(c) != 0; }))
        throw std::invalid_argument("invalid duration '" + str + "': use a number with s, m, h, d or w (e.g. 5m, 90d)");
    const auto n = static_cast<int64_t>(std::stoll(digits));
    switch (hasUnit ? std::tolower(last) : 's') {
        case 's': return std::chrono::seconds(n);
        case 'm': return std::chrono::minutes(n);
        case 'h': return std::chrono::hours(n);
        case 'd': return std::chrono::days(n);
        case 'w': return std::chrono::weeks(n);
        default: throw std::invalid_argument("invalid duration unit in '" + str + "': use s, m, h, d or w");
    }
}

// The largest unit that states the duration exactly ("5m", "90d", "45s").
inline std::string durationToString(const std::chrono::seconds d) {
    const auto s = d.count();
    if (s != 0 && s % (7 * 86400) == 0) return std::to_string(s / (7 * 86400)) + "w";
    if (s != 0 && s % 86400 == 0) return std::to_string(s / 86400) + "d";
    if (s != 0 && s % 3600 == 0) return std::to_string(s / 3600) + "h";
    if (s != 0 && s % 60 == 0) return std::to_string(s / 60) + "m";
    return std::to_string(s) + "s";
}

inline std::chrono::hours parseHoursFromDayOrHour(const std::string& str) {
    if (str.empty()) throw std::invalid_argument("Interval string cannot be empty");

    if (str.back() == 'd' || str.back() == 'D') {
        const auto days = std::stoul(str.substr(0, str.size() - 1));
        return std::chrono::hours(days * 24);
    }

    if (str.back() == 'h' || str.back() == 'H') {
        const auto hours = std::stoul(str.substr(0, str.size() - 1));
        return std::chrono::hours(hours);
    }

    // Assume hours if no suffix
    const auto hours = std::stoul(str);
    return std::chrono::hours(hours);
}

// auditing.audit_log.rotate_max_size and max_retained_logs_size, the old names of rotate_size and max_total_size: M or G, both
// counted in 1024, and M without a unit.
inline uint64_t parseOldSize(const std::string& str) {
    const auto digits = static_cast<std::size_t>(std::ranges::find_if_not(str, [](const unsigned char c) {
        return std::isdigit(c) != 0; }) - str.begin());
    const bool gb = digits < str.size() && std::tolower(static_cast<unsigned char>(str[digits])) == 'g';
    return std::stoull(str.substr(0, digits)) * (gb ? units::kGiB : units::kMiB);
}

// A size setting; one without a unit is refused: 10240 of what isn't said. Throws std::invalid_argument.
inline uint64_t sizeSetting(const std::string& key, const std::string& text) {
    if (const auto size = units::parseSize(text); size && (size->unitGiven || !size->bytes)) return size->bytes;
    throw std::invalid_argument(key + ": '" + text + "' is no size: give a number with a unit, such as 500MB or 50GB");
}

// A part of a disk: a share of it ("5%") or a size ("200GB", "1.5TB"). Neither: none ("off").
struct DiskShare {
    unsigned int percent{};
    uint64_t bytes{};

    [[nodiscard]] bool none() const { return !percent && !bytes; }
    [[nodiscard]] uint64_t of(const uint64_t capacity) const {
        return percent ? capacity / 100 * percent : bytes;
    }
    bool operator==(const DiskShare&) const = default;
};

// Throws std::invalid_argument, also for a number without a unit: 50 of what isn't said.
inline DiskShare parseDiskShare(const std::string& text) {
    if (text == "off" || text == "0") return {};
    if (text.ends_with('%') && text.size() <= 4 && std::ranges::all_of(text.substr(0, text.size() - 1), [](const unsigned char c) {
            return std::isdigit(c) != 0; }) && text.size() > 1)
        if (const auto n = std::stoul(text); n >= 1 && n <= 100) return {.percent = static_cast<unsigned int>(n), .bytes = 0};
    // Up to 2^53, which a JSON number holds.
    if (const auto size = units::parseSize(text); size && size->unitGiven && size->bytes >= units::kMB && size->bytes <= (1ULL << 53))
        return {.percent = 0, .bytes = size->bytes};
    throw std::invalid_argument("'" + text + "' is no part of a disk: give a share (5%), a size (200GB) or off");
}

inline std::string diskShareToString(const DiskShare& s) {
    if (s.none()) return "off";
    if (s.percent) return std::to_string(s.percent) + "%";
    return units::exactSize(s.bytes);
}

inline std::string hoursToDayOrHourStr(const std::chrono::hours& hours) {
    if (hours.count() % 24 == 0) return std::to_string(hours.count() / 24) + "d";
    return std::to_string(hours.count()) + "h";
}

inline log::Rotator::Compression parseCompression(const std::string& str) {
    if (str == "none") return log::Rotator::Compression::None;
    if (str == "gzip") return log::Rotator::Compression::Gzip;
    if (str == "zstd") return log::Rotator::Compression::Zstd;
    throw std::invalid_argument("Invalid compression type: " + str);
}

inline std::string compressionToString(const log::Rotator::Compression c) {
    switch (c) {
        case log::Rotator::Compression::None: return "none";
        case log::Rotator::Compression::Gzip: return "gzip";
        case log::Rotator::Compression::Zstd: return "zstd";
    }
    return "unknown";
}

}
