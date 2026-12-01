// lockbox::SealedStore (design/core/lockbox.md security property 5): envelopes in locked memory only, sealed once,
// expired lazily on every call, zeroed whenever they go.
#include "lockbox/SealedStore.hpp"

#include <vl/keykit/secret.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <mutex>
#include <span>
#include <vector>

namespace {

// Wipes the observer saw that were the size of the test envelope, with their contents after zeroing.
std::mutex sealedWipesMutex;
std::vector<std::vector<uint8_t>> sealedWipes;

void recordSealedWipe(const void*, const std::span<const uint8_t> after) {
    std::lock_guard lock(sealedWipesMutex);
    if (after.size() == 1161) sealedWipes.emplace_back(after.begin(), after.end());
}

}

class LockboxSealedStoreTest : public ::testing::Test {
protected:
    vh::lockbox::SealedStore store;
    std::vector<uint8_t> envelope = std::vector<uint8_t>(1161, 0x5a);

    void SetUp() override {
        std::lock_guard lock(sealedWipesMutex);
        sealedWipes.clear();
        vl::keykit::setWipeObserverForTesting(&recordSealedWipe);
    }
    void TearDown() override {
        store.clear();
        vl::keykit::setWipeObserverForTesting(nullptr);
    }

    std::size_t zeroedWipes() {
        std::lock_guard lock(sealedWipesMutex);
        return static_cast<std::size_t>(std::ranges::count_if(sealedWipes, [](const auto& w) {
            return std::ranges::all_of(w, [](const uint8_t b) { return b == 0; });
        }));
    }
};

TEST_F(LockboxSealedStoreTest, HoldsOnceAndReadsWithoutCopying) {
    EXPECT_TRUE(store.put("a", envelope, 200, 100));
    EXPECT_FALSE(store.put("a", std::vector<uint8_t>(1161, 0x11), 300, 100));  // sealed once
    std::vector<uint8_t> seen;
    EXPECT_TRUE(store.read("a", 150, [&](const std::span<const uint8_t> e) { seen.assign(e.begin(), e.end()); }));
    EXPECT_EQ(seen, envelope);
    EXPECT_FALSE(store.read("missing", 150, [](std::span<const uint8_t>) { FAIL() << "nothing to read"; }));
    EXPECT_TRUE(store.contains("a", 150));
    EXPECT_EQ(store.size(150), 1u);
}

TEST_F(LockboxSealedStoreTest, ExpiresLazilyAtItsUntil) {
    ASSERT_TRUE(store.put("a", envelope, 200, 100));
    ASSERT_TRUE(store.put("b", envelope, 300, 100));
    EXPECT_TRUE(store.contains("a", 199));
    EXPECT_FALSE(store.contains("a", 200));
    EXPECT_EQ(store.size(200), 1u);
    EXPECT_EQ(zeroedWipes(), 1u);
    // An expired id may be held again (a new seal of a re-issued lockbox never shares an id, but the store allows it).
    EXPECT_TRUE(store.put("a", envelope, 400, 250));
    EXPECT_FALSE(store.contains("b", 300));
}

TEST_F(LockboxSealedStoreTest, WipeAndClearZeroTheBuffers) {
    ASSERT_TRUE(store.put("a", envelope, 1000, 100));
    ASSERT_TRUE(store.put("b", envelope, 1000, 100));
    ASSERT_TRUE(store.put("c", envelope, 1000, 100));
    EXPECT_TRUE(store.wipe("a"));
    EXPECT_FALSE(store.wipe("a"));
    EXPECT_EQ(zeroedWipes(), 1u);
    EXPECT_EQ(store.clear(), 2u);
    EXPECT_EQ(zeroedWipes(), 3u);
    EXPECT_EQ(store.size(100), 0u);
}
