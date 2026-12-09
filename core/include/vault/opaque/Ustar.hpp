#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string_view>

// The header block of an opaque vault dump's archive members (vault/opaque/Store.hpp, dump): POSIX ustar, which GNU
// tar, bsdtar, busybox and Python's tarfile read. Owner and group 0 with no names, mode 0600 (files) or 0700
// (directories). A size past the header's 11 octal digits (8 GiB and up) is written in the base-256 form GNU tar,
// bsdtar and tarfile read.
namespace vh::vault::opaque {

inline constexpr std::size_t kUstarBlock = 512;
// The largest size the octal form holds.
inline constexpr uint64_t kUstarOctalSizeMax = (uint64_t{1} << 33) - 1;

// std::logic_error for a name that is empty or longer than the 100 bytes of the name field (the dump's names are
// at most ~75).
[[nodiscard]] std::array<uint8_t, kUstarBlock> ustarHeader(std::string_view name, uint64_t size, bool directory,
                                                           std::time_t mtime);

}
