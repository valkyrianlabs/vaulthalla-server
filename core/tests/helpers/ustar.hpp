#pragma once

// A minimal POSIX ustar reader for tests (an opaque vault's dump, vault/opaque/Store.hpp): directories and regular
// files, octal or base-256 sizes, the header checksum checked. Extracts into a directory the way `tar -xf` would, so a
// test can hand the result to vault::opaque::readDump without a child process. Throws std::runtime_error on anything
// it doesn't expect; refuses names that are absolute or climb out of the target.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace vh::test::ustar {

struct Entry {
    std::string name;
    char type{};
    uint64_t size{};
};

inline uint64_t field(const uint8_t* p, const std::size_t width) {
    if (p[0] & 0x80) {  // base-256
        uint64_t v = p[0] & 0x7f;
        for (std::size_t i = 1; i < width; ++i) v = (v << 8) | p[i];
        return v;
    }
    uint64_t v = 0;
    for (std::size_t i = 0; i < width && p[i] >= '0' && p[i] <= '7'; ++i) v = v * 8 + (p[i] - '0');
    return v;
}

// Every entry, in order; files are written under `into` when it is not empty.
inline std::vector<Entry> extract(const std::vector<uint8_t>& archive, const std::filesystem::path& into = {}) {
    std::vector<Entry> out;
    std::size_t at = 0;
    for (;;) {
        if (at + 512 > archive.size()) throw std::runtime_error("ustar: truncated before the end-of-archive blocks");
        const uint8_t* h = archive.data() + at;
        bool zero = true;
        for (std::size_t i = 0; i < 512; ++i) zero = zero && h[i] == 0;
        if (zero) break;
        if (std::string(reinterpret_cast<const char*>(h + 257), 5) != "ustar") throw std::runtime_error("ustar: magic");
        unsigned sum = 0;
        for (std::size_t i = 0; i < 512; ++i) sum += (i >= 148 && i < 156) ? ' ' : h[i];
        if (sum != field(h + 148, 8)) throw std::runtime_error("ustar: checksum");
        Entry e;
        e.name.assign(reinterpret_cast<const char*>(h), 100);
        e.name.resize(e.name.find('\0') == std::string::npos ? 100 : e.name.find('\0'));
        e.type = static_cast<char>(h[156]);
        e.size = field(h + 124, 12);
        at += 512;
        if (e.name.empty() || e.name.front() == '/' || e.name.find("..") != std::string::npos)
            throw std::runtime_error("ustar: unsafe name " + e.name);
        if (e.type == '0' && at + e.size > archive.size()) throw std::runtime_error("ustar: truncated " + e.name);
        if (!into.empty()) {
            if (e.type == '5') std::filesystem::create_directories(into / e.name);
            else if (e.type == '0') {
                std::filesystem::create_directories((into / e.name).parent_path());
                std::ofstream f(into / e.name, std::ios::binary);
                f.write(reinterpret_cast<const char*>(archive.data() + at), static_cast<std::streamsize>(e.size));
            } else {
                throw std::runtime_error("ustar: unexpected entry type");
            }
        }
        if (e.type == '0') at += (e.size + 511) / 512 * 512;
        out.push_back(std::move(e));
    }
    if (at + 1024 != archive.size()) throw std::runtime_error("ustar: bytes after the end-of-archive blocks");
    return out;
}

}
