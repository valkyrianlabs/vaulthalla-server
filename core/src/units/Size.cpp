#include "units/Size.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fmt/format.h>
#include <limits>
#include <stdexcept>

namespace vh::units {

namespace {

constexpr std::array<const char*, 6> kSizeUnits{"B", "kB", "MB", "GB", "TB", "PB"};

// 1000 or 1024 to the power a unit letter stands for; nullopt for an unknown unit.
std::optional<uint64_t> sizeFactor(std::string unit) {
    std::ranges::transform(unit, unit.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (unit == "b" || unit.empty()) return 1;
    const auto power = std::string_view("kmgtp").find(unit.front());
    if (power == std::string_view::npos) return std::nullopt;
    const auto rest = std::string_view(unit).substr(1);
    const uint64_t base = rest.empty() || rest == "b" ? 1000 : rest == "i" || rest == "ib" ? 1024 : 0;
    if (!base) return std::nullopt;
    uint64_t factor = base;
    for (std::size_t i = 0; i < power; ++i) factor *= base;
    return factor;
}

}

std::string sizeText(const uint64_t bytes) {
    if (bytes < 1000) return fmt::format("{} B", bytes);
    auto value = static_cast<double>(bytes);
    std::size_t unit = 0;
    // 999.5 kB would round to 1000 kB: that is 1 MB.
    while (value >= (unit ? 999.5 : 1000.0) && unit + 1 < kSizeUnits.size()) value /= 1000.0, ++unit;
    auto text = fmt::format("{:.{}f}", value, value < 9.995 ? 2 : value < 99.95 ? 1 : 0);
    if (text.contains('.')) {
        text.erase(text.find_last_not_of('0') + 1);
        if (text.ends_with('.')) text.pop_back();
    }
    return text + ' ' + kSizeUnits[unit];
}

std::string rateText(const uint64_t bytesPerSecond) { return sizeText(bytesPerSecond) + "/s"; }

std::string exactSize(const uint64_t bytes) {
    if (bytes == 0) return "0B";
    // The shorter of the two: 125GiB is 134217728kB as well, and 1024kB is 1000KiB.
    std::string out = std::to_string(bytes);
    std::size_t digits = out.size();
    out += 'B';
    for (const uint64_t base : {uint64_t{1000}, uint64_t{1024}}) {
        uint64_t n = bytes;
        std::size_t power = 0;
        while (n % base == 0 && power < 5) n /= base, ++power;
        const auto number = std::to_string(n);
        if (!power || number.size() >= digits) continue;
        digits = number.size();
        out = number + (base == 1000 ? "kMGTP" : "KMGTP")[power - 1] + (base == 1000 ? "B" : "iB");
    }
    return out;
}

std::optional<ParsedSize> parseSize(const std::string_view text) {
    const auto digit = [](const char c) { return c >= '0' && c <= '9'; };
    const auto end = static_cast<std::size_t>(std::ranges::find_if_not(text, [&](const char c) { return digit(c) || c == '.'; }) -
                                              text.begin());
    const auto number = text.substr(0, end);
    auto unit = text.substr(end);
    if (unit.starts_with(' ')) unit.remove_prefix(1);
    const auto factor = sizeFactor(std::string(unit));
    if (number.empty() || !digit(number.front()) || !digit(number.back()) || !factor || (unit.empty() && end != text.size()))
        return std::nullopt;

    constexpr auto kMost = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    const auto dot = number.find('.');
    uint64_t whole = 0;
    for (const char c : number.substr(0, dot)) {
        const auto d = static_cast<uint64_t>(c - '0');
        if (whole > (kMost - d) / 10) return std::nullopt;
        whole = whole * 10 + d;
    }
    if (whole > kMost / *factor) return std::nullopt;
    uint64_t bytes = whole * *factor;
    if (dot != std::string_view::npos) {
        const auto places = number.substr(dot + 1);
        if (places.contains('.') || places.size() > 15) return std::nullopt;
        long double part = 0;
        for (auto it = places.rbegin(); it != places.rend(); ++it) part = (part + static_cast<long double>(*it - '0')) / 10;
        const auto more = part * static_cast<long double>(*factor);
        // "1.5TB" and "0.1GB" are whole bytes; "1.5B" is a mistake. A tenth of a GiB isn't whole either: the nearest byte.
        if (*factor == 1 && more > 0) return std::nullopt;
        const auto rounded = static_cast<uint64_t>(std::llround(more));
        if (rounded > kMost - bytes) return std::nullopt;
        bytes += rounded;
    }
    return ParsedSize{.bytes = bytes, .unitGiven = !unit.empty()};
}

uint64_t sizeFrom(const std::string_view text) {
    if (const auto parsed = parseSize(text)) return parsed->bytes;
    throw std::invalid_argument("'" + std::string(text) + "' is no size: give a number with a unit, such as 500MB, 50GB or 1.5TB");
}

}
