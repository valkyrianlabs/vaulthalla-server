#pragma once

#include <cstddef>
#include <ostream>
#include <string>
#include <string_view>

inline std::ostream& operator<<(std::ostream& os, const std::u8string& u8str) {
    const std::string_view sv{reinterpret_cast<const char*>(u8str.data()), u8str.size()};
    return os << sv;
}

namespace vh::db::encoding {

inline std::string to_utf8_string(const std::u8string& u8) {
    return {reinterpret_cast<const char*>(u8.data()), u8.size()};
}

// Whole sequences only (RFC 3629): no overlong form, no surrogate, nothing above U+10FFFF.
[[nodiscard]] inline bool isUtf8(const std::string_view s) {
    for (std::size_t i = 0; i < s.size();) {
        const auto at = [&](const std::size_t k) { return k < s.size() ? static_cast<unsigned char>(s[k]) : 0U; };
        const auto c = at(i);
        const std::size_t n = c < 0x80 ? 1 : c >= 0xC2 && c <= 0xDF ? 2 : (c & 0xF0) == 0xE0 ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        if (n == 0 || (c == 0xE0 && at(i + 1) < 0xA0) || (c == 0xED && at(i + 1) > 0x9F) || (c == 0xF0 && at(i + 1) < 0x90) ||
            (c == 0xF4 && at(i + 1) > 0x8F))
            return false;
        for (std::size_t k = 1; k < n; ++k)
            if ((at(i + k) & 0xC0) != 0x80) return false;
        i += n;
    }
    return true;
}

}
