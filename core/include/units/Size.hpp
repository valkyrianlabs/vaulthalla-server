#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Sizes in bytes as text and back: the only place in the server and `vh` that does either (#674). They count in 1000 and
// say kB, MB, GB, TB, PB, as Finder, drive makers and most providers do. KiB, MiB, GiB, TiB and PiB are understood too and
// always mean 1024. The console (web/src/lib/size.ts) and Desktop (VHCore/ByteSize.swift) follow the same rule; their tests
// have the same cases.
namespace vh::units {

inline constexpr uint64_t kKB = 1000, kMB = 1000 * kKB, kGB = 1000 * kMB, kTB = 1000 * kGB;
inline constexpr uint64_t kMiB = uint64_t{1} << 20, kGiB = uint64_t{1} << 30;

// For people: three digits that count and no zeros that don't. "0 B", "999 B", "1.07 GB", "10.7 GB", "677 GB", "20 GB".
[[nodiscard]] std::string sizeText(uint64_t bytes);
// "14 MB/s"
[[nodiscard]] std::string rateText(uint64_t bytesPerSecond);

// Exact, for config.yaml and settings; parseSize() gives the same number back. "25GB" where it is whole in units of 1000,
// "25GiB" where it is in units of 1024 (a limit from before sizes counted in 1000), else the bytes: "123457B".
[[nodiscard]] std::string exactSize(uint64_t bytes);

// "25GB", "25 GB", "1.5TB", "500M", "10g": units of 1000. "25GiB", "512Mi": units of 1024. "1048576", "1048576B": bytes.
// nullopt for anything else, a part of a byte, or more than a signed 64-bit number holds. `unitGiven`: false for a bare
// number.
struct ParsedSize {
    uint64_t bytes{};
    bool unitGiven{};
};
[[nodiscard]] std::optional<ParsedSize> parseSize(std::string_view text);

// parseSize() for an option or a setting; throws std::invalid_argument saying what a size looks like.
[[nodiscard]] uint64_t sizeFrom(std::string_view text);

}
