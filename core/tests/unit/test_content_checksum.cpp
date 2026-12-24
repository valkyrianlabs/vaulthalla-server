// The CRC-32 a continued ZIP download takes from the one that was interrupted (storage/ContentChecksum.hpp): put together
// from blocks in any order, vouched for only once the bytes were authenticated, and the same after it was written down.
#include "storage/ContentChecksum.hpp"

#include <gtest/gtest.h>
#include <zlib.h>

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace vh::test_content_checksum {

using storage::ChecksumRecorder;
using storage::ContentChecksum;

namespace {

constexpr auto kBlock = ContentChecksum::kBlockBytes;

std::vector<uint8_t> content(const uint64_t size) {
    std::vector<uint8_t> out(size);
    for (uint64_t i = 0; i < size; ++i) out[i] = static_cast<uint8_t>((i * 37 + (i >> 11u)) & 0xffu);
    return out;
}

uint32_t crcOf(const std::span<const uint8_t> bytes) {
    return static_cast<uint32_t>(crc32_z(crc32_z(0L, nullptr, 0), bytes.data(), bytes.size()));
}

}

TEST(ContentChecksumTest, BlocksInAnyOrderMakeTheChecksumOfTheWhole) {
    for (const uint64_t size : {uint64_t{1}, kBlock - 1, kBlock, kBlock + 1, 3 * kBlock, 3 * kBlock + 5}) {
        const auto bytes = content(size);
        ContentChecksum checksum(size);
        for (auto block = checksum.blocks(); block-- > 0;) {
            EXPECT_FALSE(checksum.value());
            checksum.record(block, crcOf(std::span(bytes).subspan(block * kBlock, checksum.blockSize(block))));
            EXPECT_TRUE(checksum.has(block));
        }
        EXPECT_EQ(checksum.value(), crcOf(bytes)) << size;
        EXPECT_EQ(checksum.known(), checksum.blocks());
    }
    EXPECT_EQ(ContentChecksum(0).value(), 0u);
    EXPECT_THROW(ContentChecksum(10).record(1, 0), std::out_of_range);
}

TEST(ContentChecksumTest, NothingIsRecordedBeforeItsBytesWereAuthenticated) {
    const auto bytes = content(2 * kBlock + 100);
    const auto checksum = std::make_shared<ContentChecksum>(bytes.size());
    ChecksumRecorder recorder(checksum, 0);
    recorder.feed(std::span(bytes).first(kBlock + 500), false);
    EXPECT_EQ(checksum->known(), 0u);
    recorder.feed(std::span(bytes).subspan(kBlock + 500), true);  // verified by now: that covers what came before
    EXPECT_EQ(checksum->value(), crcOf(bytes));

    const auto dropped = std::make_shared<ContentChecksum>(bytes.size());
    { ChecksumRecorder unverified(dropped, kBlock); unverified.feed(std::span(bytes).subspan(kBlock), false); }
    EXPECT_EQ(dropped->known(), 0u);
    EXPECT_THROW(ChecksumRecorder(dropped, 5), std::invalid_argument);
}

TEST(ContentChecksumTest, WhatWasWrittenDownIsTakenUpAgainForTheSameContentOnly) {
    const auto bytes = content(4 * kBlock + 9);
    ContentChecksum some(bytes.size());
    for (const uint64_t block : {uint64_t{0}, uint64_t{2}, uint64_t{4}})
        some.record(block, crcOf(std::span(bytes).subspan(block * kBlock, some.blockSize(block))));
    const auto kept = some.serialize();

    ContentChecksum later(bytes.size());
    ASSERT_TRUE(later.restore(kept));
    EXPECT_EQ(later.known(), 3u);
    EXPECT_FALSE(later.has(1));
    for (const uint64_t block : {uint64_t{1}, uint64_t{3}})
        later.record(block, crcOf(std::span(bytes).subspan(block * kBlock, later.blockSize(block))));
    EXPECT_EQ(later.value(), crcOf(bytes));

    ContentChecksum whole(bytes.size());
    ASSERT_TRUE(whole.restore(later.serialize()));
    EXPECT_EQ(whole.value(), crcOf(bytes));

    EXPECT_FALSE(ContentChecksum(bytes.size() + 1).restore(kept));
    EXPECT_FALSE(ContentChecksum(bytes.size()).restore(std::span(kept).first(kept.size() - 1)));
    EXPECT_FALSE(ContentChecksum(bytes.size()).restore({}));
}

}
