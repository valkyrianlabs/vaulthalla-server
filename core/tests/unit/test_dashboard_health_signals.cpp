// What the dashboard cards judge by, DB-free: PostgreSQL's counters as windows (stats::model::DbCounterHistory), the one rule
// behind the database card's status, findings and tones (dbConcerns), and operation findings that don't hide each other.

#include "health/Catalog.hpp"
#include "stats/model/DashboardOverview.hpp"
#include "stats/model/DbCounterHistory.hpp"
#include "stats/model/DbStats.hpp"
#include "stats/model/OperationStats.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

namespace vh::test_dashboard_health_signals {

namespace sm = vh::stats::model;
using Sample = sm::DbCounterSample;

constexpr std::uint64_t kHour = 3600;
constexpr std::uint64_t kDay = 86400;
constexpr std::uint64_t kNow = 100 * kDay;

Sample at(const std::uint64_t when, const std::uint64_t deadlocks, const std::uint64_t hit = 0, const std::uint64_t read = 0) {
    return {.at = when, .deadlocks = deadlocks, .tempBytes = deadlocks * 100, .blocksHit = hit, .blocksRead = read};
}

std::vector<std::string> codes(const sm::DashboardCardSummary& card) {
    std::vector<std::string> out;
    for (const auto& e : card.errors) out.push_back(e.code);
    for (const auto& w : card.warnings) out.push_back(w.code);
    return out;
}

const sm::DashboardMetricSummary& metric(const sm::DashboardCardSummary& card, const std::string& key) {
    static const sm::DashboardMetricSummary none;
    const auto it = std::ranges::find(card.metrics, key, &sm::DashboardMetricSummary::key);
    if (it == card.metrics.end()) ADD_FAILURE() << "no metric " << key;
    return it == card.metrics.end() ? none : *it;
}

sm::DashboardCardSummary databaseCard(sm::DbStats stats) {
    stats.status = sm::dbStatus(stats);
    sm::DashboardCardSummary card;
    sm::fillDatabaseCard(card, stats);
    return card;
}

sm::DbStats connected() {
    sm::DbStats stats;
    stats.connected = true;
    stats.connectionsMax = 100;
    stats.connectionsTotal = 10;
    return stats;
}

TEST(DbCounterHistory, NothingIsSaidWithoutAnEarlierSample) {
    sm::DbCounterHistory history;
    EXPECT_FALSE(history.increase(at(kNow, 7), kDay, false));
    history.observe(at(kNow, 7));
    EXPECT_FALSE(history.increase(at(kNow, 7), kDay, false));
    EXPECT_EQ(history.increase(at(kNow + 5, 7), kDay, false)->deadlocks, 0u);
}

TEST(DbCounterHistory, OnlyWhatGrewWithinTheWindowCounts) {
    sm::DbCounterHistory history;
    for (std::uint64_t t = kNow - 30 * kHour; t <= kNow; t += 60) history.observe(at(t, t < kNow - 2 * kHour ? 5 : 8, t, t / 10));
    EXPECT_EQ(history.increase(at(kNow + 1, 8), kDay, false)->deadlocks, 3u);
    EXPECT_EQ(history.increase(at(kNow + 1, 8), kDay, false)->tempBytes, 300u);
    EXPECT_EQ(history.increase(at(kNow + 1, 8), kHour, false)->deadlocks, 0u);
    EXPECT_NEAR(static_cast<double>(history.increase(at(kNow + 1, 8, kNow, kNow / 10), kHour, true)->blocksHit), 3600.0, 61.0);
}

TEST(DbCounterHistory, AResetStartsOver) {
    sm::DbCounterHistory history;
    history.observe(at(kNow, 50, 1000000, 1000));
    history.observe(at(kNow + 60, 50, 1000100, 1000));
    history.observe(at(kNow + 120, 1, 200, 10));
    const auto grown = history.increase(at(kNow + 180, 2, 300, 20), kHour, true);
    ASSERT_TRUE(grown);
    EXPECT_EQ(grown->deadlocks, 2u);
    EXPECT_EQ(grown->blocksHit, 400u);
    EXPECT_EQ(grown->blocksRead, 20u);
}

// Two snapshots at the same time can reach the history in the other order: not a reset, or the lifetime count would
// come back as news.
TEST(DbCounterHistory, ReadsThatCrossedAreNoReset) {
    sm::DbCounterHistory history;
    history.observe(at(kNow, 50, 1000, 10));
    history.observe(at(kNow + 60, 50, 2000, 10));
    const auto grown = history.increase(at(kNow + 61, 50, 1999, 10), kHour, true);
    ASSERT_TRUE(grown);
    EXPECT_EQ(grown->deadlocks, 0u);
    EXPECT_EQ(grown->blocksHit, 1000u);
}

TEST(DbCounterHistory, SamplesFromBeforeTheDaemonWasOffAreNotTheWindowsStart) {
    sm::DbCounterHistory history;
    history.observe(at(kNow - 3 * kDay, 1));
    EXPECT_FALSE(history.increase(at(kNow, 9), kDay, false));
    history.observe(at(kNow, 9));
    EXPECT_EQ(history.increase(at(kNow + 60, 10), kDay, false)->deadlocks, 1u);
}

TEST(DbCounterHistory, StoredSamplesGoBeforeTheOnesHeld) {
    sm::DbCounterHistory history;
    history.observe(at(kNow, 9, 20, 1));
    auto old = at(kNow - kHour, 4);
    old.hasBlocks = false;
    history.seed({old, at(kNow - 60, 6, 10, 1), at(kNow + 5, 1000)});
    EXPECT_EQ(history.increase(at(kNow + 60, 9, 30, 2), kDay, false)->deadlocks, 5u);
    EXPECT_EQ(history.increase(at(kNow - 1, 6, 30, 2), kDay, true)->blocksHit, 20u) << "only samples that have blocks";
}

TEST(DatabaseCard, LifetimeCountersAndTheCacheRaiseNothing) {
    auto stats = connected();
    stats.deadlocks = 12;
    stats.tempBytes = 2ULL << 40;
    stats.deadlocks24h = 0;
    stats.tempBytes24h = 4096;
    stats.cacheHitRatio = 0.10;
    const auto card = databaseCard(stats);
    EXPECT_EQ(card.severity, "healthy");
    EXPECT_TRUE(codes(card).empty());
    EXPECT_EQ(metric(card, "deadlocks").tone, "healthy");
    EXPECT_EQ(metric(card, "deadlocks").numericValue, 0.0);
    EXPECT_EQ(metric(card, "cache_hit").tone, "info");
    EXPECT_EQ(metric(card, "cache_hit").value, "10.0%");
    EXPECT_EQ(metric(card, "temp_bytes_24h").numericValue, 4096.0);
}

TEST(DatabaseCard, WhatWasNotMeasuredIsSaid) {
    const auto card = databaseCard(connected());
    EXPECT_EQ(card.severity, "healthy");
    EXPECT_EQ(metric(card, "cache_hit").value, "not enough reads yet");
    EXPECT_FALSE(metric(card, "cache_hit").numericValue);
    EXPECT_EQ(metric(card, "deadlocks").tone, "unknown");
}

TEST(DatabaseCard, TonesAndFindingsAreOneRule) {
    auto stats = connected();
    stats.deadlocks24h = 2;
    auto card = databaseCard(stats);
    EXPECT_EQ(card.severity, "warning");
    EXPECT_EQ(codes(card), std::vector<std::string>{"system.db.warning"});
    EXPECT_EQ(card.warnings.front().metricKey, "deadlocks");
    EXPECT_EQ(metric(card, "deadlocks").tone, "warning");
    EXPECT_EQ(metric(card, "connections").tone, "healthy");

    stats.connectionsTotal = 96;
    card = databaseCard(stats);
    EXPECT_EQ(card.severity, "error");
    EXPECT_EQ(codes(card), (std::vector<std::string>{"system.db.critical", "system.db.warning"}));
    EXPECT_EQ(metric(card, "connections").tone, "error");
    EXPECT_EQ(metric(card, "deadlocks").tone, "warning");
}

TEST(DatabaseCard, DisconnectedIsOneFinding) {
    const auto card = databaseCard({});
    EXPECT_EQ(card.severity, "error");
    EXPECT_EQ(codes(card), std::vector<std::string>{"system.db.disconnected"});
}

sm::DashboardCardSummary operationsCard(sm::OperationStats stats) {
    stats.finalize();
    sm::DashboardCardSummary card;
    card.id = "system.operations";
    sm::fillOperationsCard(card, stats);
    sm::addUnexplainedFinding(card);
    return card;
}

TEST(OperationFindings, QueuedOrRunningWorkIsNoProblem) {
    sm::OperationStats stats;
    stats.pendingOperations = 5;
    stats.inProgressOperations = 2;
    stats.activeShareUploads = 3;
    stats.oldestPendingOperationAgeSeconds = 60;
    const auto busy = operationsCard(stats);
    EXPECT_EQ(busy.severity, "healthy");
    EXPECT_TRUE(codes(busy).empty());
    EXPECT_EQ(metric(busy, "pending").numericValue, 5);
    EXPECT_EQ(metric(busy, "in_progress").numericValue, 2);
    for (const auto* key : {"pending", "in_progress", "active_uploads", "oldest_pending"})
        EXPECT_EQ(metric(busy, key).tone, "info") << key;

    stats.failedOperations24h = 1;
    const auto failed = operationsCard(stats);
    EXPECT_EQ(failed.severity, "warning");
    EXPECT_EQ(codes(failed), std::vector<std::string>{"system.operations.failed_recent"});

    stats.failedOperations24h = 0;
    stats.stalledShareUploads = 1;
    const auto stalled = operationsCard(stats);
    EXPECT_EQ(stalled.severity, "error");
    EXPECT_EQ(codes(stalled), std::vector<std::string>{"system.operations.stalled"});
}

TEST(OperationFindings, AStallDoesNotHideFailures) {
    sm::OperationStats stats;
    stats.stalledOperations = 1;
    stats.pendingOperations = 1;
    stats.failedOperations24h = 3;
    sm::DashboardCardSummary card;
    sm::addOperationFindings(card, stats);
    EXPECT_EQ(codes(card), (std::vector<std::string>{"system.operations.stalled", "system.operations.failed_recent"}));
}

TEST(OperationFindings, CancellingIsNoProblem) {
    sm::OperationStats stats;
    stats.cancelledOperations24h = 4;
    stats.finalize();
    EXPECT_EQ(stats.overallStatus, "healthy");
    stats.failedShareUploads24h = 1;
    stats.finalize();
    EXPECT_EQ(stats.overallStatus, "warning");
}

TEST(UnexplainedCard, GetsAFindingOnlyWithoutOneOfItsOwn) {
    for (const std::string severity : {"unknown", "unavailable", "warning", "error"}) {
        sm::DashboardCardSummary card;
        card.id = "system.storage";
        card.severity = severity;
        sm::addUnexplainedFinding(card);
        EXPECT_EQ(codes(card), std::vector<std::string>{"system.storage.unavailable"}) << severity;
        sm::addUnexplainedFinding(card);
        EXPECT_EQ(codes(card).size(), 1u);
    }
    for (const std::string severity : {"healthy", "info"}) {
        sm::DashboardCardSummary card;
        card.severity = severity;
        sm::addUnexplainedFinding(card);
        EXPECT_TRUE(codes(card).empty()) << severity;
    }
    const auto* cls = health::findClass("system.storage.unavailable");
    ASSERT_TRUE(cls);
    EXPECT_FALSE(cls->notifies);
}

}
