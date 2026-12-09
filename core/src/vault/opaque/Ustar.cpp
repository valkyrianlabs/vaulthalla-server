#include "vault/opaque/Ustar.hpp"

#include <algorithm>
#include <stdexcept>

namespace vh::vault::opaque {

namespace ustar_detail {

// width - 1 octal digits, then NUL.
void octalField(char* field, const std::size_t width, uint64_t value) {
    field[width - 1] = '\0';
    for (std::size_t i = width - 1; i-- > 0;) {
        field[i] = static_cast<char>('0' + (value & 7));
        value >>= 3;
    }
}

void sizeField(char* field, uint64_t size) {
    constexpr std::size_t width = 12;
    if (size <= kUstarOctalSizeMax) {
        octalField(field, width, size);
        return;
    }
    // Base-256: the high bit of the first byte set, then the value big-endian in the rest.
    field[0] = static_cast<char>(0x80);
    for (std::size_t i = width; i-- > 1;) {
        field[i] = static_cast<char>(size & 0xff);
        size >>= 8;
    }
}

}

std::array<uint8_t, kUstarBlock> ustarHeader(const std::string_view name, const uint64_t size, const bool directory,
                                             const std::time_t mtime) {
    namespace ud = ustar_detail;
    if (name.empty() || name.size() > 100) throw std::logic_error("an opaque dump entry name must fit 100 bytes");
    std::array<char, kUstarBlock> h{};
    std::ranges::copy(name, h.begin());
    ud::octalField(&h[100], 8, directory ? 0700 : 0600);   // mode
    ud::octalField(&h[108], 8, 0);                          // uid
    ud::octalField(&h[116], 8, 0);                          // gid
    ud::sizeField(&h[124], directory ? 0 : size);
    ud::octalField(&h[136], 12, static_cast<uint64_t>(std::max<std::time_t>(mtime, 0)));
    std::fill_n(&h[148], 8, ' ');                           // the checksum counts its own field as spaces
    h[156] = directory ? '5' : '0';
    std::ranges::copy(std::string_view("ustar\0" "00", 8), &h[257]);
    unsigned sum = 0;
    for (const auto c : h) sum += static_cast<unsigned char>(c);
    ud::octalField(&h[148], 7, sum);                        // six digits, NUL, and the space already there
    std::array<uint8_t, kUstarBlock> out{};
    std::ranges::transform(h, out.begin(), [](const char c) { return static_cast<uint8_t>(c); });
    return out;
}

}
