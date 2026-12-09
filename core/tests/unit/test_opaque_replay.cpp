// Replay and rollback detection for an opaque copy (#554 slice F; mirror/opaque/Replay.hpp): the host's retained chain
// against what the core recorded as committed there and the generations it keeps. DB-free, pure.

#include "mirror/opaque/Replay.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace vh::test_opaque_replay {

namespace replay = vh::mirror::opaque::replay;

std::string h(const char c) { return std::string(64, c); }

// Generations from..to whose hashes are 'a' + n and whose parents name the one before.
std::vector<replay::HostGeneration> chain(const uint64_t from, const uint64_t to) {
    std::vector<replay::HostGeneration> out;
    for (auto g = from; g <= to; ++g) {
        replay::HostGeneration x{g, h(static_cast<char>('a' + g)), std::nullopt};
        if (g > 1) x.parent_hash = h(static_cast<char>('a' + g - 1));
        out.push_back(std::move(x));
    }
    return out;
}

TEST(OpaqueReplay, NothingRecordedAndAWholeChainIsAccepted) {
    EXPECT_FALSE(replay::check({}, {}));
    EXPECT_FALSE(replay::check({}, chain(1, 4)));
    EXPECT_FALSE(replay::check({}, chain(3, 5))) << "pruned below 3: still a chain";
}

TEST(OpaqueReplay, TheRecordedHeadOrANewerOneOfTheSameChainIsAccepted) {
    EXPECT_FALSE(replay::check({4, h('a' + 4)}, chain(2, 4)));
    EXPECT_FALSE(replay::check({3, h('a' + 3)}, chain(2, 4))) << "one past the record (an answer lost)";
    EXPECT_FALSE(replay::check({3, h('a' + 3)}, chain(4, 6))) << "the recorded one pruned, the next names it";
    EXPECT_FALSE(replay::check({4, std::nullopt}, chain(2, 4))) << "a record from before head_hash";
}

TEST(OpaqueReplay, AHeadOlderThanTheRecordedOneOrNoneIsARollback) {
    const auto older = replay::check({4, h('a' + 4)}, chain(1, 3));
    ASSERT_TRUE(older);
    EXPECT_EQ(older->reason, replay::kRolledBack);
    EXPECT_NE(older->detail.find("generation 3"), std::string::npos) << older->detail;
    const auto empty = replay::check({2, h('a' + 2)}, {});
    ASSERT_TRUE(empty);
    EXPECT_EQ(empty->reason, replay::kRolledBack);
}

TEST(OpaqueReplay, AnotherHashAtTheRecordedOrAKeptGenerationHasDiverged) {
    auto c = chain(1, 3);
    c[2].hash = h('z');
    const auto atRecord = replay::check({3, h('a' + 3)}, c);
    ASSERT_TRUE(atRecord);
    EXPECT_EQ(atRecord->reason, replay::kDiverged);
    // Older than the record, but kept by this core with another hash.
    auto d = chain(1, 3);
    const auto kept = replay::check({3, h('a' + 3)}, d, [](const uint64_t g) -> std::optional<std::string> {
        if (g == 1) return h('y');
        return std::nullopt;
    });
    ASSERT_TRUE(kept);
    EXPECT_EQ(kept->reason, replay::kDiverged);
    // The record pruned there, and the first retained one does not follow it.
    auto e = chain(4, 5);
    e[0].parent_hash = h('x');
    const auto pruned = replay::check({3, h('a' + 3)}, e);
    ASSERT_TRUE(pruned);
    EXPECT_EQ(pruned->reason, replay::kDiverged);
}

TEST(OpaqueReplay, ABrokenParentChainAGapOrDisorderHasDiverged) {
    auto parent = chain(1, 4);
    parent[2].parent_hash = h('q');
    const auto broken = replay::check({}, parent);
    ASSERT_TRUE(broken);
    EXPECT_EQ(broken->reason, replay::kDiverged);
    EXPECT_NE(broken->detail.find("generation 3"), std::string::npos) << broken->detail;
    auto none = chain(1, 3);
    none[1].parent_hash.reset();
    EXPECT_TRUE(replay::check({}, none));
    auto gap = chain(1, 4);
    gap.erase(gap.begin() + 1);
    EXPECT_EQ(replay::check({}, gap)->reason, replay::kDiverged);
    auto disorder = chain(1, 3);
    std::swap(disorder[0], disorder[2]);
    EXPECT_EQ(replay::check({}, disorder)->reason, replay::kDiverged);
}

}
