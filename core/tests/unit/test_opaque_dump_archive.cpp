// The header blocks of an opaque vault dump's archive (vault/opaque/Ustar.hpp, #553), DB-free: what GNU tar and
// Python's tarfile were checked against on a real dump (two generations, a zero-length object). The octal size form up
// to its last value and base-256 from 8 GiB on (no real 8 GiB dump in a unit test: the field itself is checked), the
// checksum, the type and mode, the name limit, and a member of zero bytes taking no data block.

#include "../helpers/ustar.hpp"

#include "vault/opaque/Ustar.hpp"

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

namespace vh::test_opaque_dump_archive {

namespace opq = vh::vault::opaque;

std::string sizeField(const std::array<uint8_t, opq::kUstarBlock>& h) { return {reinterpret_cast<const char*>(&h[124]), 12}; }

TEST(OpaqueDumpArchive, SizesAreOctalUpToTheirLastValueThenBase256) {
    const auto last = opq::ustarHeader("a/b", opq::kUstarOctalSizeMax, false, 1);
    EXPECT_EQ(sizeField(last), std::string("77777777777\0", 12));
    EXPECT_EQ(test::ustar::field(&last[124], 12), opq::kUstarOctalSizeMax);

    for (const uint64_t size : {opq::kUstarOctalSizeMax + 1, (uint64_t{8} << 30) + 5, uint64_t{1} << 62}) {
        const auto h = opq::ustarHeader("a/b", size, false, 1);
        EXPECT_EQ(h[124], 0x80) << size;
        uint64_t v = 0;
        for (std::size_t i = 125; i < 136; ++i) v = (v << 8) | h[i];
        EXPECT_EQ(v, size);
        EXPECT_EQ(test::ustar::field(&h[124], 12), size);
    }
    EXPECT_EQ(sizeField(opq::ustarHeader("d/", 12345, true, 1)), std::string("00000000000\0", 12)) << "a directory has none";
}

TEST(OpaqueDumpArchive, HeadersCarryTheirChecksumTypeModeAndMagic) {
    const auto f = opq::ustarHeader("opaque-vault-x/objects/y", 3, false, 1800000000);
    const auto d = opq::ustarHeader("opaque-vault-x/", 0, true, 1800000000);
    EXPECT_EQ(f[156], '0');
    EXPECT_EQ(d[156], '5');
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(&f[100]), 8), std::string("0000600\0", 8));
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(&d[100]), 8), std::string("0000700\0", 8));
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(&f[257]), 8), std::string("ustar\0" "00", 8));
    EXPECT_EQ(test::ustar::field(&f[136], 12), 1800000000u);
    EXPECT_EQ(f[155], ' ') << "six checksum digits, NUL, space";

    // A whole archive of them reads back (the checksum is checked), a zero-length member with no data block.
    std::vector<uint8_t> archive(d.begin(), d.end());
    archive.insert(archive.end(), f.begin(), f.end());
    archive.insert(archive.end(), {'a', 'b', 'c'});
    archive.resize(archive.size() + opq::kUstarBlock - 3);
    const auto empty = opq::ustarHeader("opaque-vault-x/objects/z", 0, false, 1);
    archive.insert(archive.end(), empty.begin(), empty.end());
    archive.resize(archive.size() + 2 * opq::kUstarBlock);
    const auto entries = test::ustar::extract(archive);
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(entries[1].size, 3u);
    EXPECT_EQ(entries[2].size, 0u);
    EXPECT_EQ(entries[2].type, '0');
}

TEST(OpaqueDumpArchive, NamesMustFitTheNameField) {
    EXPECT_NO_THROW((void)opq::ustarHeader(std::string(100, 'n'), 1, false, 1));
    EXPECT_THROW((void)opq::ustarHeader(std::string(101, 'n'), 1, false, 1), std::logic_error);
    EXPECT_THROW((void)opq::ustarHeader("", 1, false, 1), std::logic_error);
}

}
