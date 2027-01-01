#include "log/Tail.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>

namespace vh::log {

namespace {

// "[2027-01-01 12:55:31.123] [warning] [sync] text"; the time is this server's.
std::optional<Entry> headOf(const std::string_view line) {
    constexpr std::size_t kStamp = 25;   // "[2027-01-01 12:55:31.123]"
    if (line.size() < kStamp + 2 || line[0] != '[' || line[kStamp - 1] != ']' || line[kStamp] != ' ') return std::nullopt;
    std::tm tm{};
    int ms = 0;
    if (std::sscanf(std::string(line.substr(0, kStamp)).c_str(), "[%4d-%2d-%2d %2d:%2d:%2d.%3d]", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min,
                    &tm.tm_sec, &ms) != 7)
        return std::nullopt;
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    tm.tm_isdst = -1;
    const auto at = std::mktime(&tm);
    if (at < 0) return std::nullopt;
    Entry out{.at = static_cast<std::uint64_t>(at)};
    auto rest = line.substr(kStamp + 1);
    for (auto* field : {&out.level, &out.logger}) {
        const auto close = rest.find(']');
        if (rest.empty() || rest[0] != '[' || close == std::string_view::npos || close < 2 || close > 24) return std::nullopt;
        *field = rest.substr(1, close - 1);
        if (!std::ranges::all_of(*field, [](const unsigned char c) { return std::islower(c) != 0 || c == '_' || c == '-'; })) return std::nullopt;
        rest.remove_prefix(std::min(rest.size(), close + 2));
    }
    out.text = rest;
    return out;
}

}

std::vector<Entry> entriesOf(const std::string_view text) {
    std::vector<Entry> out;
    for (std::size_t from = 0; from < text.size();) {
        const auto end = std::min(text.find('\n', from), text.size());
        auto line = text.substr(from, end - from);
        from = end + 1;
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (auto head = headOf(line)) out.push_back(std::move(*head));
        else if (!out.empty() && !line.empty()) out.back().text.append("\n").append(line);
    }
    return out;
}

std::string tailOf(const std::filesystem::path& dir, const std::size_t most) {
    std::string out;
    for (const auto* name : {"vaulthalla.log", "vaulthalla.1.log"}) {
        std::ifstream in(dir / name, std::ios::binary | std::ios::ate);
        if (!in) continue;
        const auto size = static_cast<std::size_t>(std::max<std::streamoff>(0, in.tellg()));
        const auto want = std::min(size, most - out.size());
        std::string part(want, '\0');
        in.seekg(static_cast<std::streamoff>(size - want));
        in.read(part.data(), static_cast<std::streamsize>(want));
        part.resize(static_cast<std::size_t>(std::max<std::streamsize>(0, in.gcount())));
        out.insert(0, part);
        if (out.size() >= most) break;
    }
    return out;
}

}
