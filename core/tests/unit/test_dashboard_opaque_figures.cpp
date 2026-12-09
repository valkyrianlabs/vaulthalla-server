// The storage card's opaque vault figures (#553; stats::model::addOpaqueVaultFigures), DB-free: the "opaque" and
// "opaque_bytes" metrics only while this server hosts an opaque vault (none at zero, none while the count is unknown),
// and system.storage.no_vaults only when there are neither vault backends nor opaque vaults.

#include "stats/model/DashboardOverview.hpp"
#include "stats/model/StorageBackendStats.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <optional>
#include <string>

namespace vh::test_dashboard_opaque_figures {

namespace sm = vh::stats::model;

sm::DashboardCardSummary cardFor(const std::optional<std::uint64_t> count, const std::optional<std::uint64_t> bytes,
                                 const std::uint64_t backends = 0) {
    sm::StorageBackendStats stats;
    stats.vaultCountTotal = backends;
    stats.opaqueVaultCount = count;
    stats.opaqueStorageBytes = bytes;
    sm::DashboardCardSummary card;
    card.severity = "healthy";
    sm::addOpaqueVaultFigures(card, stats);
    return card;
}

const sm::DashboardMetricSummary* metric(const sm::DashboardCardSummary& card, const std::string& key) {
    const auto it = std::ranges::find(card.metrics, key, &sm::DashboardMetricSummary::key);
    return it == card.metrics.end() ? nullptr : &*it;
}

bool raisesNoVaults(const sm::DashboardCardSummary& card) {
    return std::ranges::any_of(card.warnings, [](const auto& w) { return w.code == "system.storage.no_vaults"; });
}

TEST(DashboardOpaqueFigures, NoMetricsAtZeroOrWhileUnknown) {
    for (const auto& card : {cardFor(0, 0), cardFor(std::nullopt, std::nullopt), cardFor(0, 0, 3),
                             cardFor(std::nullopt, std::nullopt, 3)}) {
        EXPECT_FALSE(metric(card, "opaque"));
        EXPECT_FALSE(metric(card, "opaque_bytes"));
    }
}

TEST(DashboardOpaqueFigures, MetricsWhileHosted) {
    const auto card = cardFor(2, 4096, 1);
    const auto* count = metric(card, "opaque");
    const auto* stored = metric(card, "opaque_bytes");
    ASSERT_TRUE(count && stored);
    EXPECT_EQ(count->numericValue, 2.0);
    EXPECT_EQ(count->tone, "info");
    EXPECT_EQ(stored->numericValue, 4096.0);
    EXPECT_EQ(stored->unit, "bytes");
    // The bytes unknown while the count is known: the count alone.
    const auto partial = cardFor(1, std::nullopt);
    EXPECT_TRUE(metric(partial, "opaque"));
    EXPECT_FALSE(metric(partial, "opaque_bytes"));
}

TEST(DashboardOpaqueFigures, NoVaultsOnlyWithNeitherBackendsNorOpaqueVaults) {
    EXPECT_TRUE(raisesNoVaults(cardFor(0, 0)));
    EXPECT_TRUE(raisesNoVaults(cardFor(std::nullopt, std::nullopt)));
    EXPECT_FALSE(raisesNoVaults(cardFor(1, 10))) << "a server hosting only opaque vaults has vaults";
    EXPECT_FALSE(raisesNoVaults(cardFor(0, 0, 2)));
}

}
