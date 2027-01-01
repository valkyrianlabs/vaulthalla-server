#pragma once

#include "db/query/sync/Event.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The vaults whose syncs keep failing or stopping early, in one place: the findings system.storage.sync_failing and sync_stalling
// (DashboardOverview) and the state storage.vault.list and get have of each vault (ops/VaultSyncState) are both made of it.
namespace vh::stats::model {

struct SyncTroubles {
    using Runs = db::query::sync::Event;

    std::vector<Runs::Failing> failing{};
    std::vector<Runs::Stalling> stalling{};        // without the vaults that fail, and without those below
    std::vector<unsigned int> told_elsewhere{};    // vaults whose every recent sync stopped for what another finding reports

    // Of every vault, or of one.
    [[nodiscard]] static SyncTroubles now(std::optional<unsigned int> vaultId = std::nullopt);
    [[nodiscard]] static SyncTroubles sorted(std::vector<Runs::Failing> failing, std::vector<Runs::Stalling> stalling);
};

// Whether what made a run stall is a state some other class reports, such as files that wait for a decision (files_unsent).
[[nodiscard]] bool stallHasItsOwnFinding(std::string_view reason);
// Why the last of them stopped, with the bucket's name where the vault has several.
[[nodiscard]] std::string stallReason(const db::query::sync::Event::Stalling& bucket);

}
