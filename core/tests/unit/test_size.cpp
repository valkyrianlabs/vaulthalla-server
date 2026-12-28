// Sizes as text and back (units/Size.hpp). web/src/lib/size.test.ts and Desktop's ByteSizeTests have the same table: a vault
// has one size in the console, in Desktop and in `vh`.

#include "units/Size.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace vh::test_size {

using units::exactSize;
using units::parseSize;
using units::sizeText;

TEST(Size, CountsIn1000WithThreeDigitsThatCount) {
    const std::array<std::pair<uint64_t, const char*>, 22> table{{
        {0, "0 B"}, {1, "1 B"}, {999, "999 B"}, {1000, "1 kB"}, {1024, "1.02 kB"}, {1500, "1.5 kB"}, {43008, "43 kB"},
        {999'499, "999 kB"}, {999'500, "1 MB"}, {1'000'000, "1 MB"}, {1'048'576, "1.05 MB"}, {9'994'000, "9.99 MB"},
        {9'996'000, "10 MB"}, {12'345'678, "12.3 MB"}, {99'960'000, "100 MB"}, {677'000'000'000, "677 GB"},
        {uint64_t{1} << 30, "1.07 GB"}, {uint64_t{10} << 30, "10.7 GB"}, {uint64_t{25} << 30, "26.8 GB"},
        {20'000'000'000, "20 GB"}, {uint64_t{1} << 40, "1.1 TB"}, {5'000'000'000'000'000, "5 PB"},
    }};
    for (const auto& [bytes, text] : table) EXPECT_EQ(sizeText(bytes), text) << bytes;
    EXPECT_EQ(sizeText(UINT64_MAX), "18447 PB");
    EXPECT_EQ(units::rateText(14'200'000), "14.2 MB/s");
}

TEST(Size, UnitsOf1000AndOf1024AreToldApart) {
    const std::array<std::pair<const char*, uint64_t>, 20> table{{
        {"25GB", 25'000'000'000}, {"25 GB", 25'000'000'000}, {"25G", 25'000'000'000}, {"25gb", 25'000'000'000},
        {"25GiB", uint64_t{25} << 30}, {"25 GiB", uint64_t{25} << 30}, {"25Gi", uint64_t{25} << 30}, {"25gib", uint64_t{25} << 30},
        {"500M", 500'000'000}, {"512MiB", uint64_t{512} << 20}, {"1kB", 1000}, {"1K", 1000}, {"1KiB", 1024},
        {"1.5TB", 1'500'000'000'000}, {"0.1GB", 100'000'000}, {"2TiB", uint64_t{2} << 40}, {"1048576", 1'048'576},
        {"1048576B", 1'048'576}, {"0", 0}, {"1.5GiB", uint64_t{3} << 29},
    }};
    for (const auto& [text, bytes] : table) {
        const auto parsed = parseSize(text);
        ASSERT_TRUE(parsed) << text;
        EXPECT_EQ(parsed->bytes, bytes) << text;
    }
    EXPECT_FALSE(parseSize("1048576")->unitGiven);
    EXPECT_TRUE(parseSize("5GB")->unitGiven);
}

// "10GB" was read as 10 bytes, because only its last letter was looked at.
TEST(Size, WhatIsNoSizeIsRefused) {
    for (const auto* text : {"", "GB", "-5GB", "5GX", "5 G B", "5  GB", "1.GB", ".5GB", "1.2.3GB", "1.5B", "1.5", "5bytes", "0x10",
                             "1e3MB", " 5GB", "5GB ", "9223372036854775808", "10000000PB", "nan", "inf"})
        EXPECT_FALSE(parseSize(text)) << "'" << text << "'";
    EXPECT_THROW((void)units::sizeFrom("plenty"), std::invalid_argument);
    EXPECT_EQ(units::sizeFrom("10GB"), 10'000'000'000u);
}

TEST(Size, TheExactFormGivesTheSameBytesBack) {
    EXPECT_EQ(exactSize(0), "0B");
    EXPECT_EQ(exactSize(25'000'000'000), "25GB");
    EXPECT_EQ(exactSize(uint64_t{25} << 30), "25GiB");
    EXPECT_EQ(exactSize(uint64_t{125} << 30), "125GiB") << "134217728kB as well";
    EXPECT_EQ(exactSize(1'024'000), "1024kB");
    EXPECT_EQ(exactSize(1'500'000'000), "1500MB");
    EXPECT_EQ(exactSize(123'457), "123457B");
    for (const uint64_t bytes : {uint64_t{1}, uint64_t{999}, uint64_t{4096}, uint64_t{10} << 30, uint64_t{5120} << 20,
                                 uint64_t{52'428'800}, uint64_t{53'687'091'201}, uint64_t{1} << 40, uint64_t{INT64_MAX}})
        EXPECT_EQ(parseSize(exactSize(bytes))->bytes, bytes) << exactSize(bytes);
}

}
