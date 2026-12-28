// Which bytes of a download were sent (share/Transfers.hpp). The records themselves: test_share_downloads_db.cpp.
#include "share/Transfers.hpp"

#include <gtest/gtest.h>

namespace vh::test_share_transfers {

using share::ByteRanges;

TEST(ByteRanges, WhatTouchesIsOneAndNothingCountsTwice) {
    ByteRanges sent;
    EXPECT_FALSE(sent.covers(1));
    EXPECT_TRUE(sent.covers(0));
    sent.add(100, 200);
    sent.add(300, 400);
    sent.add(150, 180);
    EXPECT_EQ(sent.text(), "100-200,300-400");
    EXPECT_EQ(sent.size(), 200u);
    sent.add(200, 300);
    EXPECT_EQ(sent.text(), "100-400");
    sent.add(50, 60);
    sent.add(0, 1000);
    EXPECT_EQ(sent.text(), "0-1000");
    EXPECT_TRUE(sent.covers(1000));
    EXPECT_FALSE(sent.covers(1001));
    sent.add(7, 7);
    EXPECT_EQ(sent.size(), 1000u);
}

TEST(ByteRanges, WhatIsAskedForAgainWasNotReceived) {
    ByteRanges sent;
    sent.add(0, 1000);
    sent.remove(400, 500);
    EXPECT_EQ(sent.text(), "0-400,500-1000");
    sent.remove(300, 600);
    EXPECT_EQ(sent.text(), "0-300,600-1000");
    sent.remove(0, 10);
    sent.remove(990, 2000);
    EXPECT_EQ(sent.text(), "10-300,600-990");
    EXPECT_TRUE(sent.has(10));
    EXPECT_FALSE(sent.has(300));
    EXPECT_EQ(sent.endBefore(500), 300u);
    EXPECT_EQ(sent.endBefore(700), 990u);
    EXPECT_EQ(sent.endBefore(10), 0u);
    sent.remove(0, 5000);
    EXPECT_EQ(sent.text(), "");
}

TEST(ByteRanges, KnowsHowFarBehindSomebodyIs) {
    const auto sent = ByteRanges::parse("0-100,200-300");
    EXPECT_EQ(sent.after(0), 100u);
    EXPECT_EQ(sent.after(90), 10u);
    EXPECT_EQ(sent.after(100), 0u);
    EXPECT_EQ(sent.after(150), 0u);
    EXPECT_EQ(sent.after(299), 1u);
    EXPECT_EQ(sent.after(1000), 0u);
    EXPECT_EQ(ByteRanges{}.after(0), 0u);
}

TEST(ByteRanges, SurvivesBeingWrittenDown) {
    EXPECT_EQ(ByteRanges::parse("0-100,200-300").text(), "0-100,200-300");
    EXPECT_EQ(ByteRanges::parse("").size(), 0u);
    EXPECT_EQ(ByteRanges::parse("x,5-3,7,10-20").text(), "10-20");
    ByteRanges scattered;
    for (uint64_t i = 0; i < 2 * ByteRanges::kMaxPieces; ++i) scattered.add(i * 10, i * 10 + 1);
    EXPECT_EQ(scattered.size(), ByteRanges::kMaxPieces);
    scattered.add(1, 10);  // joining what is there always goes
    EXPECT_EQ(scattered.endBefore(5), 11u);
}

}
