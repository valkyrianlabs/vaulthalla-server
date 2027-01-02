// Live progress of the sync passes (sync/Progress.hpp, design/sync/progress.md), DB-free: what the registry shows while a
// pass runs, what stays after it, and the time left. The estimate is held against a large sync over a home line:
// eight files at once at 40-70 MB/s together, and one 47 GB file alone at the end at 8-9 MB/s.

#include "ops/SyncStatus.hpp"
#include "storage/s3/TransferObserver.hpp"
#include "sync/Progress.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace vh::test_sync_progress {

using namespace vh::sync::progress;
using namespace std::chrono_literals;
using storage::s3::PartRetry;
using storage::s3::ScopedTransferObserver;

constexpr uint64_t MB = 1'000'000, GB = 1'000 * MB;
constexpr RemoteRef kRemote{.vault_id = 7, .id = 3};

struct SyncProgress : testing::Test {
    Clock::time_point steady = Clock::now();
    std::time_t wall = 1'800'000'000;
    std::shared_ptr<Registry> registry = std::make_shared<Registry>([this] { return Registry::Now{steady, wall}; });

    void pass(const std::chrono::milliseconds time) {
        steady += time;
        wall += std::chrono::duration_cast<std::chrono::seconds>(time).count();
    }
    [[nodiscard]] Pass begin(const unsigned failures = 0) const {
        return registry->begin({.remote = kRemote, .run_uuid = "run", .trigger = "schedule", .failures_before = failures});
    }
    [[nodiscard]] Snapshot now() const { return *registry->read(kRemote).running; }
};

std::vector<Planned> files(const std::vector<uint64_t>& sizes) {
    std::vector<Planned> out;
    for (std::size_t i = 0; i < sizes.size(); ++i)
        out.push_back({.file_id = static_cast<uint32_t>(i + 1), .path = "/f" + std::to_string(i), .bytes = sizes[i]});
    return out;
}

TEST_F(SyncProgress, AFileCountsByTheByteLongBeforeItIsThrough) {
    const auto pass_ = begin();
    EXPECT_EQ(now().phase, Phase::Preparing);
    pass_.plan(files({47 * GB, 100 * MB}), 2, 8);
    auto big = pass_.transfer(0);
    big.start();
    for (int s = 1; s <= 60; ++s) {
        pass(1s);
        big.sent(static_cast<uint64_t>(s) * 9 * MB);
    }
    const auto shown = now();
    EXPECT_EQ(shown.phase, Phase::Transferring);
    EXPECT_EQ(shown.total.files, 2u);
    EXPECT_EQ(shown.total.bytes, 47 * GB + 100 * MB);
    EXPECT_EQ(shown.done.files, 0u);
    EXPECT_EQ(shown.moved, 540 * MB);
    EXPECT_EQ(shown.states[0], State::Active);
    EXPECT_EQ(shown.states[1], State::Waiting);
    EXPECT_NEAR(shown.speed, 9e6, 5e5);
    EXPECT_NEAR(shown.details.at(0).speed, 9e6, 1e6);
}

// The driver confirms parts and libcurl counts inside the running one; both reach the file through the thread's observer.
TEST_F(SyncProgress, PartsAndTheBytesInsideThemReachTheFile) {
    const auto pass_ = begin();
    pass_.plan(files({200 * MB}), 0, 8);
    auto file = pass_.transfer(0);
    file.start();
    {
        ScopedTransferObserver observer(file);
        ASSERT_EQ(ScopedTransferObserver::current(), &observer);
        observer.moved(0, 5 * MB);
        EXPECT_EQ(now().details.at(0).moved, 5 * MB);
        observer.confirmed(64 * MB);
        EXPECT_EQ(now().details.at(0).moved, 64 * MB);
        observer.moved(0, 1 * MB);   // too soon after the last report: held back
        EXPECT_EQ(now().details.at(0).moved, 64 * MB);
    }
    EXPECT_EQ(ScopedTransferObserver::current(), nullptr);
}

TEST_F(SyncProgress, ADroppedPartShowsAsRetryingAtOnceAndMovesOn) {
    const auto pass_ = begin();
    pass_.plan(files({200 * MB}), 0, 8);
    auto file = pass_.transfer(0);
    file.start();
    ScopedTransferObserver observer(file);
    observer.confirmed(64 * MB);
    pass(1s);
    file.sent(100 * MB);
    observer.retrying({.part = 2, .parts = 4, .attempt = 1, .attempts = 6, .pause = 1500ms, .connection = true});

    auto shown = now();
    EXPECT_EQ(shown.states[0], State::Retrying);
    ASSERT_TRUE(shown.details.at(0).retry);
    EXPECT_EQ(shown.details.at(0).retry->part.part, 2u);
    EXPECT_EQ(shown.details.at(0).retry->next_try_at, wall + 2);
    EXPECT_EQ(shown.details.at(0).moved, 64 * MB) << "what the lost part had sent doesn't count";

    pass(2s);
    file.sent(70 * MB);
    shown = now();
    EXPECT_EQ(shown.states[0], State::Active);
    EXPECT_FALSE(shown.details.at(0).retry);
    EXPECT_EQ(shown.details.at(0).retries, 1u);
}

// 2026-12-25: two of 25 files failed early and the round said "running" for three and a half hours more.
TEST_F(SyncProgress, AFailureShowsWhileTheRestIsStillGoing) {
    const auto pass_ = begin();
    pass_.plan(files({1 * GB, 47 * GB}), 0, 8);
    auto small = pass_.transfer(0), big = pass_.transfer(1);
    small.start();
    big.start();
    pass(5s);
    small.failed("Failed to upload part 3: the connection was lost");
    auto shown = now();
    EXPECT_EQ(shown.states[0], State::Failed);
    EXPECT_EQ(shown.failed.files, 1u);
    EXPECT_EQ(shown.failed.bytes, 1 * GB);
    EXPECT_EQ(shown.details.at(0).error, "Failed to upload part 3: the connection was lost");
    EXPECT_EQ(shown.states[1], State::Active);

    big.done();
    pass_.finish("error", "1 async sync operation(s) failed");
    const auto after = registry->read(kRemote);
    EXPECT_FALSE(after.running);
    ASSERT_TRUE(after.last);
    EXPECT_EQ(after.last->total.files, 2u);
    EXPECT_EQ(after.last->done.files, 1u);
    ASSERT_EQ(after.last->planned->size(), 1u) << "only what failed is kept";
    EXPECT_EQ(after.last->planned->front().path, "/f0");
    EXPECT_FALSE(after.last->details.at(0).error.empty());
}

TEST_F(SyncProgress, WhatFailedStaysUntilAPassSettlesIt) {
    auto first = begin();
    first.plan(files({1 * GB}), 0, 8);
    first.transfer(0).start();
    first.transfer(0).failed("lost");
    first.finish("error", "");

    const auto stalled = begin(1);
    EXPECT_EQ(now().failures_before, 1u);
    EXPECT_TRUE(registry->read(kRemote).last) << "the next pass runs, and what failed is still to be seen";
    stalled.finish("stalled", "the bucket can't be reached");
    EXPECT_EQ(registry->read(kRemote).last->status, "stalled");
    EXPECT_EQ(registry->read(kRemote).last->failed.files, 1u) << "it never got to try it again";
    EXPECT_EQ(registry->read(kRemote).last->planned->front().path, "/f0");

    begin(1).finish("success", "");
    EXPECT_FALSE(registry->read(kRemote).last) << "it found nothing left to send";
}

// A pass over the one file an event named, or one that ran out of requests, says nothing about the others.
TEST_F(SyncProgress, APassThatNeverTriedAFileKeepsItsFailure) {
    const auto first = begin();
    first.plan(files({1 * GB, 2 * GB}), 0, 8);
    for (const std::size_t i : {0U, 1U}) {
        first.transfer(i).start();
        first.transfer(i).failed("lost " + std::to_string(i));
    }
    first.finish("error", "");

    const auto scoped = registry->begin({.remote = kRemote, .run_uuid = "scoped", .trigger = "webhook", .scoped = true});
    auto one = files({3 * GB, 2 * GB});   // another file, and the second that failed
    one[0].file_id = 9;
    scoped.plan(one, 0, 8);
    for (const std::size_t i : {0U, 1U}) {
        scoped.transfer(i).start();
        scoped.transfer(i).done();
    }
    scoped.finish("success", "");
    auto last = *registry->read(kRemote).last;
    ASSERT_EQ(last.planned->size(), 1u);
    EXPECT_EQ(last.planned->front().path, "/f0");
    EXPECT_EQ(last.failed.files, 1u);
    EXPECT_EQ(last.failed.bytes, 1 * GB);
    EXPECT_EQ(last.details.at(0).error, "lost 0");

    const auto budget = begin(1);
    budget.plan(files({1 * GB}), 0, 8);
    budget.transfer(0).notDone();
    budget.finish("stalled", "the request budget is used up");
    EXPECT_EQ(registry->read(kRemote).last->failed.files, 1u);

    const auto full = begin(2);   // the file is gone from the vault: a full pass that went well settles it
    full.plan({{.file_id = 12, .path = "/new", .bytes = 1 * GB}}, 0, 8);
    full.transfer(0).start();
    full.transfer(0).done();
    full.finish("success", "");
    EXPECT_EQ(registry->read(kRemote).last->failed.files, 0u);
}

TEST_F(SyncProgress, AFullPassForgetsWhatNoLongerNeedsSending) {
    const auto first = begin();
    first.plan(files({1 * GB, 2 * GB}), 0, 8);
    for (const std::size_t i : {0U, 1U}) {
        first.transfer(i).start();
        first.transfer(i).failed("lost");
    }
    first.finish("error", "");
    // The first was deleted, so the next full pass doesn't plan it; the second fails again.
    const auto second = begin(1);
    second.plan({{.file_id = 2, .path = "/f1", .bytes = 2 * GB}}, 0, 8);
    second.transfer(0).start();
    second.transfer(0).failed("lost again");
    second.finish("error", "");
    auto last = *registry->read(kRemote).last;
    ASSERT_EQ(last.planned->size(), 1u);
    EXPECT_EQ(last.planned->front().path, "/f1");
    EXPECT_EQ(last.failed.files, 1u);
    EXPECT_EQ(last.details.at(0).error, "lost again");
}

TEST_F(SyncProgress, FilesOnlyTheBucketHasAreToldApartByTheirPath) {
    const auto bucketOnly = [](const std::string& path) { return Planned{.file_id = 0, .path = path, .bytes = 1 * MB}; };
    const auto first = begin();
    first.plan({bucketOnly("/a"), bucketOnly("/b")}, 0, 8);
    for (const std::size_t i : {0U, 1U}) {
        first.transfer(i).start();
        first.transfer(i).failed("lost");
    }
    first.finish("error", "");
    const auto scoped = registry->begin({.remote = kRemote, .run_uuid = "scoped", .trigger = "webhook", .scoped = true});
    scoped.plan({bucketOnly("/b")}, 0, 8);
    scoped.transfer(0).start();
    scoped.transfer(0).done();
    scoped.finish("success", "");
    const auto last = *registry->read(kRemote).last;
    ASSERT_EQ(last.planned->size(), 1u);
    EXPECT_EQ(last.planned->front().path, "/a");
}

TEST_F(SyncProgress, ARoundThatEndedBadlyWithoutAFileIsSettledByAGoodOne) {
    begin().finish("error", "the bucket could not be listed");
    EXPECT_EQ(registry->read(kRemote).last->status, "error");
    begin(1).finish("success", "");
    EXPECT_FALSE(registry->read(kRemote).last);
}

TEST_F(SyncProgress, AMillionFailuresAreCountedAndAFewExplained) {
    const auto pass_ = begin();
    pass_.plan(files(std::vector<uint64_t>(kKeptErrors + 50, 1 * MB)), 0, 8);
    for (std::size_t i = 0; i < kKeptErrors + 50; ++i) {
        pass_.transfer(i).start();
        // Cut in the middle of a character, and from a proxy that knows no UTF-8.
        pass_.transfer(i).failed(std::string(kMaxErrorBytes - 1, 'x') + "\xC3\xA9 caf\xE9");
    }
    const auto shown = now();
    EXPECT_EQ(shown.failed.files, kKeptErrors + 50);
    EXPECT_EQ(shown.details.size(), kKeptErrors);
    EXPECT_NO_THROW((void)nlohmann::json(shown.details.at(0).error).dump());
    EXPECT_LE(shown.details.at(0).error.size(), kMaxErrorBytes + 3);
    pass_.finish("error", "caf\xE9");
    const auto last = *registry->read(kRemote).last;
    EXPECT_EQ(last.planned->size(), kKeptErrors + 50);
    EXPECT_EQ(last.details.size(), kKeptErrors);
    // Whether a failure's time is still kept tells how many others there were, so who sees a part gets none.
    std::vector<bool> one(kKeptErrors + 50, false);
    one[0] = true;
    EXPECT_TRUE(ops::sync_status::passJson(last, one, false).at("failures").at(0).at("ended_at").is_null());
    EXPECT_FALSE(ops::sync_status::passJson(last, one, true).at("failures").at(0).at("ended_at").is_null());
    EXPECT_NO_THROW((void)nlohmann::json(last.reason).dump());
}

TEST_F(SyncProgress, APauseFailsNothingItself) {
    const auto pass_ = begin();
    pass_.plan(files({1 * GB, 1 * GB}), 0, 8);
    pass_.transfer(0).start();
    pass_.transfer(0).notDone();
    pass_.transfer(1).start();
    pass_.transfer(1).failed("the disk is full");
    pass_.finish("cancelled", "The bucket was paused.");
    EXPECT_EQ(registry->read(kRemote).last->failed.files, 1u) << "only what failed of something else";
}

TEST_F(SyncProgress, AnOldPassCannotReportIntoTheNextOne) {
    const auto old = begin();
    old.plan(files({1 * GB}), 0, 8);
    auto late = old.transfer(0);
    const auto next = begin();
    next.plan(files({2 * GB}), 0, 8);
    const auto revision = registry->revision(kRemote);
    late.start();
    late.failed("late");
    old.finish("error", "");
    EXPECT_EQ(registry->revision(kRemote), revision);
    EXPECT_EQ(now().failed.files, 0u);
    registry->forget(kRemote.vault_id);
    EXPECT_EQ(registry->revision(kRemote), 0u);
    next.finish("success", "");   // and nothing comes back
    EXPECT_FALSE(registry->read(kRemote).last);
}

TEST_F(SyncProgress, AFileFromAnotherBucketShowsItsFetchApartFromItsUpload) {
    auto planned = files({1 * GB});
    planned[0].relayed = true;
    const auto pass_ = begin();
    pass_.plan(planned, 0, 8);
    auto file = pass_.transfer(0);
    int beats = 0;
    file.onMove([&] { ++beats; });
    file.start();
    pass(1s);
    file.received(400 * MB);
    EXPECT_EQ(now().details.at(0).fetched, 400 * MB);
    EXPECT_EQ(now().moved, 0u) << "nothing is in the bucket yet";
    pass(1s);
    file.sent(30 * MB);
    EXPECT_EQ(now().details.at(0).moved, 30 * MB);
    EXPECT_EQ(beats, 2);
}

// ---- time left -------------------------------------------------------------------------------------------------------

Remaining left(const uint64_t bytes, const bool active = false) { return {.bytes = bytes, .whole = !active, .active = active}; }

Rates eightAtOnce() {
    Rates rates;
    for (int i = 0; i < 8; ++i) rates.moved(8, 120 * 8 * MB, 120);   // two minutes, 8 MB/s each
    return rates;
}

TEST(SyncEta, NothingIsClaimedBeforeItWasMeasured) {
    EXPECT_FALSE(estimate({left(47 * GB)}, 8, Rates{}));
    Rates brief;
    brief.moved(1, 30 * MB, 3);
    EXPECT_FALSE(estimate({left(47 * GB)}, 8, brief));
    EXPECT_FALSE(estimate({}, 8, eightAtOnce()));
}

// Eight together do 64 MB/s. 47 GB at that speed would be 12 minutes; the file goes alone at 8 MB/s and takes 98.
TEST(SyncEta, TheLastLargeFileIsCountedAtTheSpeedOfOne) {
    std::vector<Remaining> files;
    for (int i = 0; i < 7; ++i) files.push_back(left(1 * GB, true));
    files.push_back(left(47 * GB, true));
    const auto eta = estimate(files, 8, eightAtOnce());
    ASSERT_TRUE(eta);
    const auto truth = 47e9 / 8e6;
    EXPECT_LT(static_cast<double>(eta->low.count()), truth);
    EXPECT_GT(static_cast<double>(eta->high.count()), truth);
    EXPECT_GT(static_cast<double>(eta->low.count()), truth / 2) << "not the hours-too-early guess of the average speed";
    ASSERT_TRUE(eta->alone);
    EXPECT_EQ(eta->alone->files, 1u);
    EXPECT_NEAR(eta->alone->speed, 8e6, 1e5);
}

// Downloads follow the uploads; a short one at the end doesn't take the explanation away.
TEST(SyncEta, ADownloadAfterwardsDoesNotHideWhyTheUploadsTakeLong) {
    std::vector<Remaining> files(7, left(1 * GB, true));
    files.push_back(left(47 * GB, true));
    files.push_back({.bytes = 1 * GB, .direction = Direction::Down});
    const auto eta = estimate(files, 8, eightAtOnce());
    ASSERT_TRUE(eta && eta->alone);
    EXPECT_EQ(eta->alone->files, 1u);
}

TEST(SyncEta, ManyFilesOfOneSizeNeedNoExplanation) {
    const auto eta = estimate(std::vector(80, left(1 * GB)), 8, eightAtOnce());
    ASSERT_TRUE(eta);
    const auto truth = 80e9 / 64e6;
    EXPECT_LE(static_cast<double>(eta->low.count()), truth);
    EXPECT_GE(static_cast<double>(eta->high.count()), truth);
    EXPECT_LT((eta->high - eta->low).count(), truth / 3);
    EXPECT_FALSE(eta->alone);
}

TEST(SyncEta, SmallFilesTakeTheirTimeWhateverTheirSize) {
    Rates rates;
    for (int i = 0; i < 20; ++i) rates.smallFile(0.4);
    const auto eta = estimate(std::vector(1000, left(2000)), 8, rates);
    ASSERT_TRUE(eta);
    EXPECT_NEAR(static_cast<double>(eta->low.count()), 45, 3);
    EXPECT_NEAR(static_cast<double>(eta->high.count()), 55, 3);
}

// Someone who sees one of two large files learns nothing about the other: not that it is moving, not that it failed, not
// how large it is, and of their own failure not the provider's words.
TEST_F(SyncProgress, WhatIsShownTellsNothingAboutAFileOneMayNotSee) {
    const auto pass_ = begin();
    auto plan = files(std::vector<uint64_t>(8, 200 * MB));
    plan[6].bytes = 40 * GB;
    plan[7].bytes = 47 * GB;
    pass_.plan(plan, 3, 8);
    for (std::size_t i = 0; i < 8; ++i) pass_.transfer(i).start();
    for (int s = 1; s <= 20; ++s) {
        pass(1s);
        for (std::size_t i = 0; i < 8; ++i) pass_.transfer(i).sent(static_cast<uint64_t>(s) * 8 * MB);
    }
    const std::vector<bool> all(8, true);
    std::vector<bool> mine(8, false);
    mine[6] = true;
    ASSERT_FALSE(ops::sync_status::passJson(now(), all, true).at("time_left").at("alone").is_null());
    auto shown = ops::sync_status::passJson(now(), mine, false);
    ASSERT_FALSE(shown.at("time_left").is_null());
    EXPECT_TRUE(shown.at("time_left").at("alone").is_null()) << shown.dump();
    EXPECT_EQ(shown.at("total").at("files"), 1u);
    EXPECT_EQ(shown.at("removals"), 0u);

    const std::string words = "403 arn:aws:iam::123456789012:user/x may not s3:PutObject on some-bucket";
    pass_.transfer(7).failed(words);
    pass_.finish("error", words);
    shown = ops::sync_status::passJson(*registry->read(kRemote).last, {false}, false);
    EXPECT_EQ(shown.at("status"), "success");
    EXPECT_TRUE(shown.at("reason").is_null());
    auto unlisted = *registry->read(kRemote).last;   // one that failed at no file says so to everybody
    unlisted.failed = {};
    EXPECT_EQ(ops::sync_status::passJson(unlisted, {false}, false).at("status"), "error");
    EXPECT_EQ(shown.at("failed").at("files"), 0u);
    shown = ops::sync_status::passJson(*registry->read(kRemote).last, {true}, false);
    EXPECT_EQ(shown.at("status"), "error");
    EXPECT_EQ(shown.at("failures").at(0).at("error"), ops::sync_status::kPlainError);
    shown = ops::sync_status::passJson(*registry->read(kRemote).last, {true}, true);
    EXPECT_EQ(shown.at("failures").at(0).at("error"), words);
}

TEST(SyncEta, AViewersFilesEndBeforeTheOthersDo) {
    auto mine = left(1 * GB, true), other = left(47 * GB, true);
    other.counted = false;
    const auto eta = estimate({mine, other}, 8, eightAtOnce());
    ASSERT_TRUE(eta);
    EXPECT_LT(eta->high, 5min);
}

}
