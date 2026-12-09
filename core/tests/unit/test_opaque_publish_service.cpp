// The opaque copies' publisher service (#554 slice E2; mirror/opaque/PublishService.hpp), DB-free: its schedule against
// a fake backend, an injected clock (a number the test moves), a fixed jitter and an inline or queued runner. No
// threads, waits or timers, but in OpaquePublishServiceThread.* (the real loop). Covered: resume on start without a
// change, a change published once after the quiet period, a burst capped at the window, two copies with one down, a
// slow copy holding back no other, the exact retry schedule of each failure class (link down, busy host with Retry-After, refused generation, content changed, keys not loaded),
// the failures that need a person never retried, nothing spinning over a simulated day, a manual sync during a
// publish, on a failed copy and past a backoff, a chain that moves during a delivery, and the health finding. Slice F:
// a link coming up runs the replay check before any delivery; a host that rolled back stops that copy for a person.

#include "db/query/fs/ChangeLog.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "health/Catalog.hpp"
#include "mirror/opaque/PublishService.hpp"
#include "mirror/opaque/Publisher.hpp"
#include "peer/Links.hpp"
#include "stats/model/DashboardOverview.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <deque>
#include <future>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace vh::test_opaque_publish_service {

using vh::mirror::opaque::PublishBackend;
using vh::mirror::opaque::PublishChain;
using vh::mirror::opaque::PublishDelivered;
using vh::mirror::opaque::PublishLink;
using vh::mirror::opaque::PublishPolicy;
using vh::mirror::opaque::PublishService;
namespace pub = vh::mirror::opaque::publisher;
using std::chrono::seconds;

constexpr std::time_t kStart = 1'800'000'000;

struct Call {
    std::string kind;   // chain | deliver | check
    uint32_t id{};
    std::time_t at{};
    bool operator==(const Call&) const = default;
};

std::ostream& operator<<(std::ostream& os, const Call& c) { return os << c.kind << "(" << c.id << ")@" << c.at - kStart; }

// A vault's chain is a number that grows when the vault is dirty; each link answers what its script says, by default
// "current at the chain's head".
class FakeBackend final : public PublishBackend {
public:
    std::vector<PublishLink> rows;
    std::map<uint32_t, uint64_t> head;          // vault -> chain head
    std::map<uint32_t, bool> dirty;             // vault -> changed since its last chain publish
    std::map<uint32_t, std::string> chainRefusal;  // vault -> reason the chain refuses with
    std::map<uint32_t, std::function<PublishDelivered(uint32_t)>> script;   // link -> outcome
    std::map<uint32_t, std::function<PublishDelivered(uint32_t)>> checkScript;   // link -> replay check's outcome
    std::vector<Call> calls;
    std::map<uint32_t, std::pair<uint32_t, std::optional<std::time_t>>> schedules;
    std::vector<uint32_t> marked;
    std::function<std::time_t()> clock;

    std::function<void()> onLinks;   // the thread tests' sync point
    std::vector<PublishLink> links() override {
        if (onLinks) onLinks();
        return rows;
    }

    PublishChain publishChain(const uint32_t vaultId, const std::time_t now) override {
        calls.push_back({"chain", vaultId, now});
        PublishChain out;
        if (const auto it = chainRefusal.find(vaultId); it != chainRefusal.end()) {
            out.refused = it->second;
            out.head = head[vaultId] ? std::optional<uint64_t>(head[vaultId]) : std::nullopt;
        } else {
            if (dirty[vaultId] || head[vaultId] == 0) {
                ++head[vaultId];
                out.fresh = true;
            }
            dirty[vaultId] = false;
            out.head = head[vaultId];
        }
        return out;
    }

    PublishDelivered deliver(const uint32_t linkId, const std::time_t now) override {
        calls.push_back({"deliver", linkId, now});
        PublishDelivered out;
        const auto vault = vaultOf(linkId);
        if (const auto it = script.find(linkId); it != script.end()) out = it->second(linkId);
        else out = {.state = "current", .head = head[vault]};
        out.chain_head = head[vault];
        return out;
    }

    // By default the host's chain agrees with the record: no state, nothing decided.
    PublishDelivered check(const uint32_t linkId, const std::time_t now) override {
        calls.push_back({"check", linkId, now});
        if (const auto it = checkScript.find(linkId); it != checkScript.end()) return it->second(linkId);
        return {};
    }

    void schedule(const uint32_t linkId, const uint32_t attempts, const std::optional<std::time_t> next) override {
        schedules[linkId] = {attempts, next};
    }
    void markPublishing(const uint32_t linkId, std::time_t) override { marked.push_back(linkId); }

    [[nodiscard]] uint32_t vaultOf(const uint32_t linkId) const {
        for (const auto& r : rows)
            if (r.link_id == linkId) return r.vault_id;
        return 0;
    }
    [[nodiscard]] std::vector<std::time_t> deliveriesOf(const uint32_t linkId) const {
        std::vector<std::time_t> out;
        for (const auto& c : calls)
            if (c.kind == "deliver" && c.id == linkId) out.push_back(c.at - kStart);
        return out;
    }
    [[nodiscard]] std::vector<std::time_t> checksOf(const uint32_t linkId) const {
        std::vector<std::time_t> out;
        for (const auto& c : calls)
            if (c.kind == "check" && c.id == linkId) out.push_back(c.at - kStart);
        return out;
    }
    [[nodiscard]] std::vector<std::time_t> chainsOf(const uint32_t vaultId) const {
        std::vector<std::time_t> out;
        for (const auto& c : calls)
            if (c.kind == "chain" && c.id == vaultId) out.push_back(c.at - kStart);
        return out;
    }
};

PublishDelivered behind(const std::string_view reason, const std::optional<uint64_t> head = std::nullopt,
                        const std::optional<std::time_t> notBefore = std::nullopt) {
    return {.state = "behind", .reason = std::string(reason), .not_before = notBefore, .head = head};
}
PublishDelivered failed(const std::string_view reason) { return {.state = "failed", .reason = std::string(reason)}; }

class OpaquePublishServiceTest : public ::testing::Test {
protected:
    std::time_t now{kStart};
    std::shared_ptr<FakeBackend> backend = std::make_shared<FakeBackend>();
    std::deque<std::function<void()>> queued;
    bool queue{false};   // jobs wait in `queued` until run() instead of running at once
    std::shared_ptr<PublishService> service;

    void SetUp() override {
        backend->clock = [this] { return now; };
        service = std::make_shared<PublishService>(
            backend, [this] { return now; }, [] { return 0.0; },
            [this](std::function<void()> job) {
                if (queue) queued.push_back([this, job = std::move(job)] { job(); });
                else job();
                return true;
            });
    }

    void link(const uint32_t id, const uint32_t vault, const std::string& state = "current",
              const std::optional<uint64_t> head = 1, const std::optional<std::string>& reason = std::nullopt,
              const uint32_t attempts = 0) {
        backend->rows.push_back({.link_id = id, .vault_id = vault, .peer_id = id * 10, .state = state, .reason = reason,
                                 .head = head, .attempts = attempts});
        if (head) backend->head[vault] = std::max(backend->head[vault], *head);
    }

    // Ticks at `now` until nothing more starts (inline jobs).
    std::size_t settle() {
        std::size_t total = 0;
        for (int i = 0; i < 20; ++i) {
            const auto n = service->tick();
            total += n;
            if (n == 0) break;
        }
        return total;
    }
    void at(const std::time_t offset) {
        now = kStart + offset;
        (void)settle();
    }
    // Runs the oldest queued job.
    void runOne() {
        ASSERT_FALSE(queued.empty());
        auto job = std::move(queued.front());
        queued.pop_front();
        job();
    }
    void change(const uint32_t vault) {
        backend->dirty[vault] = true;
        service->noteChanged(vault);
    }
};

// =========================================================================================================== waking

TEST_F(OpaquePublishServiceTest, OnStartEveryVaultResumesAndOnlyCopiesThatLackTheHeadAreDelivered) {
    link(1, 10, "behind", 1, std::string(pub::kLinkDown), 2);
    link(2, 10, "current", 2);
    link(3, 10, "publishing", 2);   // interrupted by the restart
    link(4, 20, "failed", 1, std::string(pub::kCopyMissing));
    link(5, 30, "current", 4);
    at(0);
    EXPECT_EQ(backend->chainsOf(10), std::vector<std::time_t>{0}) << "no change was needed";
    EXPECT_EQ(backend->chainsOf(30), std::vector<std::time_t>{0});
    EXPECT_TRUE(backend->chainsOf(20).empty()) << "its only copy waits on a person";
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0});
    EXPECT_TRUE(backend->deliveriesOf(2).empty()) << "current at the head: nothing to send, nothing asked";
    EXPECT_EQ(backend->deliveriesOf(3), std::vector<std::time_t>{0});
    EXPECT_TRUE(backend->deliveriesOf(4).empty());
    EXPECT_TRUE(backend->deliveriesOf(5).empty());
    ASSERT_TRUE(service->link(4));
    EXPECT_TRUE(service->link(4)->needs_person);
    EXPECT_EQ(backend->schedules[1], std::make_pair(0u, std::optional<std::time_t>{}))
        << "the resumed copy is current: its count reset";
}

TEST_F(OpaquePublishServiceTest, AChangeIsPublishedOnceAfterTheQuietPeriod) {
    link(1, 10);
    at(0);
    backend->calls.clear();
    now = kStart + 100;
    change(10);
    EXPECT_EQ(service->vaultDue(10), kStart + 102);
    at(101);
    EXPECT_TRUE(backend->calls.empty()) << "not before the quiet period";
    at(102);
    EXPECT_EQ(backend->calls, (std::vector<Call>{{"chain", 10, kStart + 102}, {"deliver", 1, kStart + 102}}));
    at(500);
    EXPECT_EQ(backend->calls.size(), 2u) << "one publish, nothing after";
    EXPECT_FALSE(service->nextDue() && *service->nextDue() <= now) << "nothing is due";
}

TEST_F(OpaquePublishServiceTest, ABurstIsOnePublishAndASteadyStreamIsCappedAtTheWindow) {
    link(1, 10);
    at(0);
    backend->calls.clear();
    for (int i = 0; i < 10; ++i) {   // ten changes a second apart
        now = kStart + 100 + i;
        change(10);
        (void)settle();
    }
    at(110);
    EXPECT_TRUE(backend->calls.empty());
    at(111);
    at(120);
    EXPECT_EQ(backend->chainsOf(10), std::vector<std::time_t>{111}) << "the last change + 2 s";
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{111});

    backend->calls.clear();
    for (int i = 0; i <= 40; ++i) {   // a change every second for 40 s
        now = kStart + 200 + i;
        change(10);
        (void)settle();
    }
    at(241);
    at(242);
    at(260);
    EXPECT_EQ(backend->chainsOf(10), (std::vector<std::time_t>{230, 242})) << "capped 30 s after the first change";
}

TEST_F(OpaquePublishServiceTest, AJournalPassWakesOnlyVaultsWithCopies) {
    link(1, 10);
    at(0);
    backend->calls.clear();
    now = kStart + 50;
    service->noteSequenced({.revision = 9, .numbered = 3, .vaults = {{.vault_id = 10, .revision = 9},
                                                                     {.vault_id = 77, .revision = 8}}});
    EXPECT_EQ(service->vaultDue(10), kStart + 52);
    EXPECT_FALSE(service->vaultDue(77));
    at(52);
    EXPECT_EQ(backend->chainsOf(10), std::vector<std::time_t>{52});
    EXPECT_TRUE(backend->chainsOf(77).empty());
}

TEST_F(OpaquePublishServiceTest, AnAcceptedCopyIsPublishedWhenTheRowsAreReadAgain) {
    link(1, 10);
    at(0);
    link(2, 10, "never", std::nullopt);
    service->linksChanged();
    at(5);
    EXPECT_EQ(backend->deliveriesOf(2), std::vector<std::time_t>{5}) << "its first publish, no change needed";
}

// ============================================================================================= independent copies

TEST_F(OpaquePublishServiceTest, TwoCopiesOneDownTheOtherStaysCurrent) {
    link(1, 10);
    link(2, 10);
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown, 1); };
    at(0);
    now = kStart + 10;
    change(10);
    at(12);
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{12});
    EXPECT_EQ(backend->deliveriesOf(2), std::vector<std::time_t>{12});
    EXPECT_EQ(service->link(1)->due, kStart + 12 + 23);
    EXPECT_FALSE(service->link(2)->due);
    // Another change: the current copy gets it at once, the down one waits out its backoff.
    now = kStart + 20;
    change(10);
    at(22);
    EXPECT_EQ(backend->deliveriesOf(2), (std::vector<std::time_t>{12, 22}));
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{12});
    at(35);
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{12, 35}));
}

TEST_F(OpaquePublishServiceTest, ASlowCopyHoldsBackNoOtherAndFollowsAChainThatMovedMeanwhile) {
    link(1, 10);
    link(2, 10);
    at(0);
    queue = true;
    now = kStart + 10;
    change(10);
    now = kStart + 12;
    ASSERT_EQ(service->tick(), 1u);
    runOne();   // chain: generation 2
    ASSERT_EQ(service->tick(), 2u);
    // Copy 1 is slow: its job is in flight (not ended); copy 2's ends.
    auto slow = std::move(queued.front());
    queued.pop_front();
    runOne();
    EXPECT_TRUE(service->link(1)->running);
    // A new change: the chain and copy 2 again while copy 1 still sends.
    now = kStart + 20;
    change(10);
    now = kStart + 22;
    ASSERT_EQ(service->tick(), 1u);
    runOne();   // chain: generation 3
    ASSERT_EQ(service->tick(), 1u) << "copy 2 only";
    runOne();
    EXPECT_EQ(backend->deliveriesOf(2), (std::vector<std::time_t>{12, 22}));
    // Copy 1 ends at the generation it started with (2): the rest follows at once.
    backend->script[1] = [](uint32_t) { return PublishDelivered{.state = "current", .head = 2}; };
    now = kStart + 30;
    slow();
    EXPECT_EQ(service->link(1)->due, now) << "the chain took a generation during its delivery";
    backend->script.erase(1);
    ASSERT_EQ(service->tick(), 1u);
    runOne();
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{30, 30}));
    EXPECT_FALSE(service->link(1)->due);
}

// ==================================================================================================== retry schedule

TEST_F(OpaquePublishServiceTest, BackoffDoublesFromItsBaseToItsCapAndJitterOnlyShortensIt) {
    const PublishPolicy p;
    const std::vector<int64_t> want{23, 45, 90, 180, 360, 675, 675, 675};
    for (uint32_t n = 1; n <= want.size(); ++n) EXPECT_EQ(PublishService::backoff(p, n, 0.0).count(), want[n - 1]) << n;
    for (uint32_t n = 1; n <= 12; ++n) {
        EXPECT_LE(PublishService::backoff(p, n, 0.999999).count(), p.backoff_cap.count()) << n;
        EXPECT_GT(PublishService::backoff(p, n, 0.999999).count(), PublishService::backoff(p, n, 0.0).count()) << n;
    }
    EXPECT_EQ(PublishService::backoff(p, 1, 0.5).count(), 26);   // 23 + floor(7.5 * 0.5)
}

TEST_F(OpaquePublishServiceTest, ALinkThatIsDownIsRetriedOnTheBackoffScheduleAndASuccessResetsIt) {
    link(1, 10, "never", std::nullopt);
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
    at(0);
    std::time_t t = 0;
    for (int i = 0; i < 8; ++i) {
        ASSERT_TRUE(service->link(1)->due);
        t = *service->link(1)->due - kStart;
        at(t - 1);   // nothing a second early
        at(t);
    }
    EXPECT_EQ(backend->deliveriesOf(1),
              (std::vector<std::time_t>{0, 23, 68, 158, 338, 698, 1373, 2048, 2723}));
    EXPECT_EQ(backend->schedules[1].first, 9u);
    EXPECT_EQ(backend->schedules[1].second, kStart + 2723 + 675) << "the next attempt is kept on the row";
    // Up again: current, the count back to zero; the next failure starts over at the base.
    backend->script.erase(1);
    at(*service->link(1)->due - kStart);
    EXPECT_EQ(service->link(1)->attempts, 0u);
    EXPECT_EQ(backend->schedules[1], std::make_pair(0u, std::optional<std::time_t>{}));
    backend->script[1] = [](uint32_t) { return behind(pub::kHostUnreachable); };
    now = kStart + 5000;
    change(10);
    at(5002);
    EXPECT_EQ(service->link(1)->due, kStart + 5002 + 23);
}

TEST_F(OpaquePublishServiceTest, ABusyHostIsAskedAgainOnlyAfterItsRetryAfter) {
    link(1, 10, "never", std::nullopt);
    backend->script[1] = [this](uint32_t) { return behind(pub::kHostBusy, std::nullopt, now + 30); };
    at(0);
    EXPECT_EQ(service->link(1)->due, kStart + 30) << "Retry-After 30 is later than the first backoff (23)";
    at(29);
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0});
    at(30);
    EXPECT_EQ(service->link(1)->due, kStart + 30 + 45) << "the backoff (45) is later than Retry-After now";
    at(75);
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 30, 75}));
}

TEST_F(OpaquePublishServiceTest, ARefusedGenerationBacksOffAfterItsReRead) {
    // The publisher re-read the host's head and retried once before it answered this (OpaquePublisherDbTest).
    link(1, 10, "never", std::nullopt);
    backend->script[1] = [](uint32_t) { return behind(pub::kGenerationRefused, 1); };
    at(0);
    at(23);
    at(68);
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 23, 68}));
    EXPECT_FALSE(service->link(1)->needs_person);
    EXPECT_EQ(service->link(1)->due, kStart + 68 + 90);
}

TEST_F(OpaquePublishServiceTest, ContentThatChangedWhileItWasSentIsPublishedAgainPromptlyThenBacksOff) {
    link(1, 10, "never", std::nullopt);
    backend->script[1] = [](uint32_t) { return behind(pub::kContentChanged, 1); };
    at(0);
    for (const auto t : {2, 4, 6, 6 + 23, 6 + 23 + 45}) {
        EXPECT_EQ(service->vaultDue(10), kStart + t) << "a new generation is owed";
        EXPECT_FALSE(service->link(1)->due) << "the copy follows the chain";
        at(t);
    }
    EXPECT_EQ(backend->chainsOf(10), (std::vector<std::time_t>{0, 2, 4, 6, 29, 74}));
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 2, 4, 6, 29, 74}));
    EXPECT_EQ(backend->schedules[1].second, kStart + 74 + 90);
}

TEST_F(OpaquePublishServiceTest, KeysNotLoadedYetAreRetriedButARefusalThatNeedsAPersonIsNot) {
    link(1, 10, "never", std::nullopt);
    link(2, 20, "never", std::nullopt);
    backend->chainRefusal[10] = "opaque_keys_unavailable";
    backend->chainRefusal[20] = "opaque_bucket_only_files";
    at(0);
    EXPECT_EQ(service->vaultDue(10), kStart + 23);
    EXPECT_FALSE(service->link(1)->needs_person);
    EXPECT_TRUE(service->link(2)->needs_person);
    EXPECT_EQ(backend->schedules[2], std::make_pair(1u, std::optional<std::time_t>{}));
    backend->chainRefusal.erase(10);
    at(23);
    EXPECT_EQ(backend->chainsOf(10), (std::vector<std::time_t>{0, 23}));
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{23});
    for (int i = 1; i <= 24; ++i) {   // a day of hourly changes: the cache vault is never tried again
        now = kStart + i * 3600;
        change(20);
        at(i * 3600 + 2);
    }
    EXPECT_EQ(backend->chainsOf(20), std::vector<std::time_t>{0});
}

TEST_F(OpaquePublishServiceTest, AFailureThatNeedsAPersonStopsThatCopyOnly) {
    for (const auto reason : {pub::kPeerRevoked, pub::kCopyMissing, pub::kHostDiverged, pub::kObjectConflict}) {
        backend = std::make_shared<FakeBackend>();
        SetUp();
        link(1, 10, "never", std::nullopt);
        link(2, 10, "never", std::nullopt);
        backend->script[1] = [reason](uint32_t) { return failed(reason); };
        at(0);
        for (int i = 1; i <= 24; ++i) {
            now = kStart + i * 3600;
            change(10);
            at(i * 3600 + 2);
        }
        EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0}) << reason;
        EXPECT_EQ(backend->deliveriesOf(2).size(), 25u) << reason << ": the other copy keeps up";
        EXPECT_TRUE(service->link(1)->needs_person) << reason;
        EXPECT_FALSE(service->link(1)->due) << reason;
        EXPECT_EQ(backend->schedules[1], std::make_pair(1u, std::optional<std::time_t>{})) << reason;
        EXPECT_FALSE(pub::retried(reason)) << reason;
    }
    for (const auto reason : {pub::kHostBusy, pub::kLinkDown, pub::kHostUnreachable, pub::kContentChanged,
                              pub::kGenerationRefused, pub::kPublishError})
        EXPECT_TRUE(pub::retried(reason)) << reason;
}

TEST_F(OpaquePublishServiceTest, NothingSpinsOverASimulatedDay) {
    link(1, 10, "never", std::nullopt);   // down all day
    link(2, 20, "never", std::nullopt);   // busy all day, Retry-After 30
    link(3, 30, "never", std::nullopt);   // content changes under every read all day
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
    backend->script[2] = [this](uint32_t) { return behind(pub::kHostBusy, std::nullopt, now + 30); };
    backend->script[3] = [](uint32_t) { return behind(pub::kContentChanged); };
    at(0);
    std::size_t ticks = 0;
    std::time_t nextChange = 600;
    while (now < kStart + 86400) {
        const auto due = service->nextDue();
        ASSERT_TRUE(due);
        ASSERT_GT(*due, now) << "something is due now that nothing starts: a spin";
        const auto t = std::min(*due, kStart + nextChange);
        now = t;
        if (now == kStart + nextChange) {   // the vault changes every 10 minutes
            change(10);
            nextChange += 600;
        }
        (void)settle();
        ASSERT_LT(++ticks, 2000u);
    }
    // At most one attempt per backoff step and then one per capped interval (675 s at this jitter): 8 + 86400 / 675.
    const auto bound = 8u + 86400u / 675u + 1u;
    EXPECT_LE(backend->deliveriesOf(1).size(), bound);
    EXPECT_LE(backend->deliveriesOf(2).size(), bound);
    EXPECT_LE(backend->deliveriesOf(3).size(), bound + 3u);   // three prompt retries first
    EXPECT_GE(backend->deliveriesOf(1).size(), 86400u / 900u) << "but it keeps trying";
}

// ======================================================================================================= manual sync

TEST_F(OpaquePublishServiceTest, AManualSyncDuringAServicePublishRunsOnceItEndedNeverAlongsideIt) {
    link(1, 10);
    at(0);
    queue = true;
    now = kStart + 10;
    change(10);
    now = kStart + 12;
    ASSERT_EQ(service->tick(), 1u);
    runOne();   // chain
    ASSERT_EQ(service->tick(), 1u);   // the delivery, in flight
    EXPECT_TRUE(service->link(1)->running);
    now = kStart + 13;
    ASSERT_TRUE(service->syncNow(1, false));
    EXPECT_TRUE(backend->marked.empty()) << "it is publishing already";
    EXPECT_EQ(service->tick(), 0u) << "nothing starts while the copy is being delivered";
    EXPECT_FALSE(service->vaultDue(10)) << "not even the chain";
    runOne();   // the service's delivery ends
    EXPECT_EQ(service->vaultDue(10), now) << "then the manual sync's chain and copy, at once";
    ASSERT_EQ(service->tick(), 1u);
    runOne();
    ASSERT_EQ(service->tick(), 1u);
    runOne();
    // (a queued job calls the backend when it runs: the service's delivery ran at 13, then the manual sync's)
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{13, 13}));
    EXPECT_EQ(backend->chainsOf(10), (std::vector<std::time_t>{0, 12, 13}));
    EXPECT_EQ(service->tick(), 0u);
}

TEST_F(OpaquePublishServiceTest, AManualSyncRetriesAFailedCopyAndSkipsABackoff) {
    link(1, 10, "failed", 1, std::string(pub::kCopyMissing), 1);
    link(2, 10, "never", std::nullopt);
    backend->script[2] = [](uint32_t) { return behind(pub::kHostUnreachable); };
    at(0);
    for (int i = 0; i < 7; ++i) at(*service->link(2)->due - kStart);   // backoff grown to the cap
    EXPECT_EQ(*service->link(2)->due - now, 675);
    const auto before = backend->deliveriesOf(2).size();

    now += 10;
    ASSERT_TRUE(service->syncNow(1, false));
    ASSERT_TRUE(service->syncNow(2, false));
    EXPECT_EQ(backend->marked, (std::vector<uint32_t>{1, 2})) << "both rows show publishing at once";
    EXPECT_FALSE(service->link(1)->needs_person);
    (void)settle();
    EXPECT_EQ(backend->deliveriesOf(1).size(), 1u) << "the failed copy is tried again";
    EXPECT_EQ(backend->deliveriesOf(2).size(), before + 1) << "the backed-off copy at once";
    EXPECT_FALSE(service->link(1)->needs_person) << "it is current now";
    EXPECT_FALSE(service->syncNow(99, false)) << "not an accepted copy";
}

// ========================================================================================================= link up

TEST_F(OpaquePublishServiceTest, ALinkComingUpRetriesItsCopiesBehindForTheLinkOnceAndKeepsTheCount) {
    link(1, 10, "never", std::nullopt);   // peer 10: down
    link(2, 20, "never", std::nullopt);   // peer 20: busy
    link(3, 30, "failed", 1, std::string(pub::kCopyMissing), 1);   // peer 30: waits on a person
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
    backend->script[2] = [this](uint32_t) { return behind(pub::kHostBusy, std::nullopt, now + 30); };
    at(0);
    EXPECT_EQ(service->link(1)->due, kStart + 23);
    now = kStart + 5;
    service->linkUp(10);
    service->linkUp(20);
    service->linkUp(30);
    EXPECT_EQ(service->link(1)->due, kStart + 5) << "at once";
    EXPECT_EQ(service->link(1)->attempts, 1u) << "the count stays until a delivery succeeds";
    EXPECT_EQ(backend->schedules[1].first, 1u);
    EXPECT_EQ(service->link(2)->due, kStart + 30) << "a busy copy keeps its Retry-After";
    EXPECT_TRUE(service->link(3)->needs_person) << "a copy that needs a person is not retried by a link-up";
    at(5);
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 5}));
    EXPECT_EQ(service->link(1)->due, kStart + 5 + 45) << "still down: the normal schedule goes on from the count";
    now = kStart + 6;
    service->linkUp(10);
    EXPECT_EQ(service->link(1)->due, kStart + 50) << "one immediate retry until a scheduled attempt has run";
    at(50);
    EXPECT_EQ(service->link(1)->due, kStart + 50 + 90);
    backend->script.erase(1);   // up for real
    now = kStart + 60;
    service->linkUp(10);
    EXPECT_EQ(service->link(1)->due, kStart + 60) << "after a scheduled attempt, the next link-up retries it again";
    at(60);
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 5, 50, 60}));
    EXPECT_EQ(service->link(1)->attempts, 0u);
    EXPECT_FALSE(service->link(1)->due);
    EXPECT_TRUE(backend->deliveriesOf(3).empty());
}

TEST_F(OpaquePublishServiceTest, AFlappingLinkDoesNotSpin) {
    link(1, 10, "never", std::nullopt);
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
    at(0);
    std::size_t ticks = 0;
    std::time_t nextUp = 10;
    while (now < kStart + 86400) {
        const auto due = service->nextDue();
        ASSERT_TRUE(due);
        ASSERT_GT(*due, now) << "a spin";
        now = std::min(*due, kStart + nextUp);
        if (now == kStart + nextUp) {   // the link comes up every 10 s, all day, and never stays
            service->linkUp(10);
            nextUp += 10;
        }
        (void)settle();
        ASSERT_LT(++ticks, 20000u);
    }
    // At most one extra attempt per scheduled one: twice the down-all-day bound.
    EXPECT_LE(backend->deliveriesOf(1).size(), 2u * (8u + 86400u / 675u + 1u));
}

// #554 slice F: the link-up hook runs replay detection for that server's copies before any of them is delivered.
TEST_F(OpaquePublishServiceTest, ALinkComingUpChecksItsCopiesForReplayBeforeAnyDeliveryThenRetriesAsUsual) {
    link(1, 10, "never", std::nullopt);   // peer 10: down
    backend->rows.push_back({.link_id = 2, .vault_id = 20, .peer_id = 10, .state = "current", .head = 1});
    backend->head[20] = 1;
    link(3, 30, "never", std::nullopt);   // another server: not checked
    backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
    backend->script[3] = [](uint32_t) { return behind(pub::kLinkDown); };
    at(0);
    backend->script.erase(1);   // up, and its chain is the one this server committed there
    queue = true;
    now = kStart + 5;
    service->linkUp(10);
    EXPECT_EQ(service->tick(), 2u) << "the two checks, nothing else";
    EXPECT_EQ(service->tick(), 0u) << "no delivery while its check runs";
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0});
    runOne();
    runOne();
    EXPECT_EQ(backend->checksOf(1), std::vector<std::time_t>{5});
    EXPECT_EQ(backend->checksOf(2), std::vector<std::time_t>{5});
    EXPECT_TRUE(backend->checksOf(3).empty());
    EXPECT_EQ(service->tick(), 1u) << "then the copy behind for the link, at once";
    runOne();
    EXPECT_EQ(backend->deliveriesOf(1), (std::vector<std::time_t>{0, 5}));
    EXPECT_TRUE(backend->deliveriesOf(2).empty()) << "current at the head: checked, nothing sent";
    EXPECT_EQ(service->link(1)->attempts, 0u);
    EXPECT_FALSE(service->link(1)->needs_person);
    EXPECT_FALSE(service->link(2)->needs_person);
}

TEST_F(OpaquePublishServiceTest, ALinkComingUpToAHostThatRolledBackStopsThatCopyForAPersonAndDeliversNothing) {
    for (const auto reason : {pub::kHostRolledBack, pub::kHostDiverged}) {
        backend = std::make_shared<FakeBackend>();
        SetUp();
        link(1, 10, "never", std::nullopt);
        link(2, 20, "never", std::nullopt);
        backend->script[1] = [](uint32_t) { return behind(pub::kLinkDown); };
        at(0);
        // The record kept (head 3); a delivery would find the same before sending anything.
        backend->checkScript[1] = [reason](uint32_t) {
            return PublishDelivered{.state = "failed", .reason = std::string(reason), .head = 3};
        };
        backend->script[1] = [reason](uint32_t) { return failed(reason); };
        now = kStart + 5;
        service->linkUp(10);
        (void)settle();
        EXPECT_EQ(backend->checksOf(1), std::vector<std::time_t>{5}) << reason;
        EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0}) << reason << ": nothing delivered";
        EXPECT_TRUE(service->link(1)->needs_person) << reason;
        EXPECT_FALSE(service->link(1)->due) << reason;
        EXPECT_EQ(backend->schedules[1], std::make_pair(2u, std::optional<std::time_t>{})) << reason;
        EXPECT_FALSE(pub::retried(reason)) << reason;
        // Never on its own again: changes for a day, the link coming up again; the other copy keeps up.
        for (int i = 1; i <= 24; ++i) {
            now = kStart + i * 3600;
            change(10);
            change(20);
            service->linkUp(10);
            at(i * 3600 + 2);
        }
        EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{0}) << reason;
        EXPECT_EQ(backend->checksOf(1), std::vector<std::time_t>{5}) << reason;
        EXPECT_EQ(backend->deliveriesOf(2).size(), 25u) << reason;
        EXPECT_GT(service->nextDue().value_or(0), now) << reason << ": nothing spins";

        // The health finding: a failed copy is raised at once, as an error.
        vh::stats::model::DashboardCardSummary card;
        card.severity = "healthy";
        vh::stats::model::addOpaqueCopyBehindFinding(
            card, {{.link_id = 1, .vault_id = 10, .state = "failed", .reason = std::string(reason),
                    .behind_since = kStart + 5}});
        ASSERT_EQ(card.errors.size(), 1u) << reason;
        EXPECT_EQ(card.severity, "error") << reason;
    }
}

TEST_F(OpaquePublishServiceTest, AManualSyncOfACopyThatRolledBackChecksAgainAndStaysFailed) {
    link(1, 10, "failed", 3, std::string(pub::kHostRolledBack), 1);
    backend->script[1] = [](uint32_t) { return failed(pub::kHostRolledBack); };   // the host's chain is still wrong
    at(0);
    EXPECT_TRUE(service->link(1)->needs_person) << "failed on the row: stopped from the start";
    EXPECT_TRUE(backend->deliveriesOf(1).empty());
    now = kStart + 10;
    ASSERT_TRUE(service->syncNow(1, false));
    EXPECT_FALSE(service->link(1)->needs_person);
    (void)settle();
    EXPECT_EQ(backend->deliveriesOf(1), std::vector<std::time_t>{10}) << "the delivery that checks the chain first";
    EXPECT_TRUE(service->link(1)->needs_person) << "still failed";
    EXPECT_FALSE(service->link(1)->due);
    EXPECT_EQ(backend->schedules[1], std::make_pair(2u, std::optional<std::time_t>{}));
    at(86400);
    EXPECT_EQ(backend->deliveriesOf(1).size(), 1u) << "not retried on its own";
}

// ===================================================================================================== the observers

TEST_F(OpaquePublishServiceTest, TheObserversAreSetOnlyWhileThereAreCopiesAndClearedWhenTheLastGoes) {
    ASSERT_FALSE(db::query::fs::ChangeLog::hasObserver());
    ASSERT_FALSE(vh::peer::LinkService::hasLinkUpObserver());
    service->watchWithoutRunningForTesting();
    at(0);
    EXPECT_FALSE(db::query::fs::ChangeLog::hasObserver()) << "no accepted copy: the journal is not sequenced for us";
    link(1, 10);
    service->linksChanged();
    at(1);
    EXPECT_TRUE(db::query::fs::ChangeLog::hasObserver());
    EXPECT_TRUE(vh::peer::LinkService::hasLinkUpObserver());
    // What the journal tells reaches the service; a re-seal (no journal entry) does too.
    backend->calls.clear();
    db::query::fs::ChangeLog::notifyResealed(10);
    EXPECT_EQ(service->vaultDue(10), kStart + 3);
    backend->rows.clear();
    service->linksChanged();
    at(4);
    EXPECT_FALSE(db::query::fs::ChangeLog::hasObserver()) << "the last copy went";
    EXPECT_FALSE(vh::peer::LinkService::hasLinkUpObserver());
    link(1, 10);
    service->linksChanged();
    at(5);
    EXPECT_TRUE(db::query::fs::ChangeLog::hasObserver());
    service.reset();   // an instance that goes clears what it set
    EXPECT_FALSE(db::query::fs::ChangeLog::hasObserver());
    EXPECT_FALSE(vh::peer::LinkService::hasLinkUpObserver());
}

// The real thread, started and stopped with fakes: it stops at once from its idle wait and clears the observers.
TEST(OpaquePublishServiceThread, StartsAndStopsPromptlyWithNothingDueAndWithACopy) {
    for (const bool withCopy : {false, true}) {
        auto backend = std::make_shared<FakeBackend>();
        if (withCopy) backend->rows.push_back({.link_id = 1, .vault_id = 10, .peer_id = 100, .state = "current",
                                               .head = 1});
        backend->head[10] = 1;
        std::promise<void> reached;
        auto reachedFuture = reached.get_future();
        std::once_flag once;
        const auto signal = [&] { std::call_once(once, [&] { reached.set_value(); }); };
        // Without a copy the first row read is the sync point; with one, the start's chain job (after the read and
        // the observers are set), which this runner never runs.
        if (!withCopy) backend->onLinks = signal;
        const auto service = std::make_shared<PublishService>(
            backend, [] { return kStart; }, [] { return 0.0; },
            [&](std::function<void()>) {
                signal();
                return true;
            });
        service->start();
        ASSERT_EQ(reachedFuture.wait_for(std::chrono::seconds(10)), std::future_status::ready) << withCopy;
        EXPECT_EQ(db::query::fs::ChangeLog::hasObserver(), withCopy);
        EXPECT_EQ(vh::peer::LinkService::hasLinkUpObserver(), withCopy);
        const auto started = std::chrono::steady_clock::now();
        service->stop();
        EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(2)) << "stopped from its idle wait";
        EXPECT_FALSE(service->isRunning());
        EXPECT_FALSE(db::query::fs::ChangeLog::hasObserver());
        EXPECT_FALSE(vh::peer::LinkService::hasLinkUpObserver());
    }
}

// The real loop with jobs on threads of their own, as the daemon runs it (found by `vhh drill opaque`, 2026-12-09): a
// chain publish that ends while the loop waits makes its copies due, and their delivery starts then, not at the next
// 5-minute refresh. The same for a delivery that leaves the copy due again (the chain moved on meanwhile).
TEST(OpaquePublishServiceThread, AJobEndingWhileTheLoopWaitsStartsWhatItMadeDue) {
    struct Backend final : PublishBackend {
        std::mutex m;
        std::vector<std::string> calls;
        std::promise<void> delivered, again;
        int deliveries{0};
        std::vector<PublishLink> links() override {
            return {{.link_id = 1, .vault_id = 10, .peer_id = 100, .state = "never"}};
        }
        PublishChain publishChain(uint32_t, std::time_t) override {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));   // ends while the loop waits
            std::scoped_lock lock(m);
            calls.push_back("chain");
            return {.head = 1, .fresh = true};
        }
        PublishDelivered deliver(uint32_t, std::time_t) override {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            std::scoped_lock lock(m);
            calls.push_back("deliver");
            // The first delivery finds the chain moved on (head 2): the copy is due again at once.
            if (++deliveries == 1) {
                delivered.set_value();
                return {.state = "current", .head = 1, .chain_head = 2};
            }
            if (deliveries == 2) again.set_value();
            return {.state = "current", .head = 2, .chain_head = 2};
        }
        PublishDelivered check(uint32_t, std::time_t) override { return {}; }
        void schedule(uint32_t, uint32_t, std::optional<std::time_t>) override {}
        void markPublishing(uint32_t, std::time_t) override {}
    };
    auto backend = std::make_shared<Backend>();
    auto first = backend->delivered.get_future();
    auto second = backend->again.get_future();
    std::mutex threadsMutex;
    std::vector<std::thread> threads;
    const auto service = std::make_shared<PublishService>(
        backend, [] { return kStart; }, [] { return 0.0; },
        [&](std::function<void()> job) {
            std::scoped_lock lock(threadsMutex);
            threads.emplace_back(std::move(job));
            return true;
        });
    service->start();
    EXPECT_EQ(first.wait_for(std::chrono::seconds(10)), std::future_status::ready)
        << "the chain's end made the copy due; the loop must not sleep until its refresh";
    EXPECT_EQ(second.wait_for(std::chrono::seconds(10)), std::future_status::ready)
        << "a delivery that left the copy behind the chain's head delivers again at once";
    service->stop();
    std::scoped_lock lock(threadsMutex);
    for (auto& t : threads) t.join();
}

// ===================================================================================================== health finding

TEST(OpaqueCopyBehindFinding, ListsTheCopiesAndIsAnErrorOnlyWhenOneNeedsAPerson) {
    namespace sm = vh::stats::model;
    sm::DashboardCardSummary card;
    card.severity = "healthy";
    sm::addOpaqueCopyBehindFinding(card, {});
    EXPECT_TRUE(card.warnings.empty());
    EXPECT_TRUE(card.errors.empty());
    EXPECT_EQ(card.severity, "healthy");

    sm::addOpaqueCopyBehindFinding(card, {{.link_id = 7, .vault_id = 3, .state = "behind", .reason = "peer_link_down",
                                           .behind_since = kStart}});
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings.front().code, "system.storage.opaque_copy_behind");
    EXPECT_EQ(card.warnings.front().message,
              "The opaque copy of vault 3 (link 7) has not been current for more than a day; publishing is retried.");
    EXPECT_EQ(card.severity, "warning");

    sm::DashboardCardSummary worse;
    worse.severity = "healthy";
    sm::addOpaqueCopyBehindFinding(worse, {{.link_id = 7, .vault_id = 3, .state = "behind", .behind_since = kStart},
                                           {.link_id = 9, .vault_id = 5, .state = "failed",
                                            .reason = "host_copy_missing", .behind_since = kStart}});
    ASSERT_EQ(worse.errors.size(), 1u);
    EXPECT_EQ(worse.errors.front().message,
              "The opaque copy of vault 5 (link 9, host_copy_missing) has failed and is not retried until someone fixes "
              "the cause and syncs it (vh mirror opaque sync). The opaque copy of vault 3 (link 7) has not been current "
              "for more than a day; publishing is retried.");
    EXPECT_EQ(worse.severity, "error");
    EXPECT_TRUE(worse.warnings.empty()) << "one finding per node";

    const auto* cls = health::findClass("system.storage.opaque_copy_behind");
    ASSERT_TRUE(cls);
    EXPECT_EQ(cls->cardId, "system.storage");
    EXPECT_EQ(cls->maxSeverity, "error");
    EXPECT_TRUE(cls->notifies);
    EXPECT_EQ(vh::stats::model::kOpaqueCopyBehindAfter, std::chrono::hours(24));
}

}
