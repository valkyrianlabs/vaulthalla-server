#pragma once

#include "diag/Failure.hpp"
#include "ops/Actor.hpp"
#include "stats/model/SyncTroubles.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// Whether a vault's syncs work, for whoever may see the vault (storage.vault.list and get, VaultSyncState in the contract). It says
// "failing" and "stalling" exactly when the health findings do (stats/model/SyncTroubles.hpp).
namespace vh::ops::vaults {

struct SyncState {
    enum class Kind {
        Unknown,    // no sync has succeeded yet, sync is off, or it stops for what another finding reports
        Ok,         // neither of the two below
        Failing,    // every recent sync failed
        Stalling    // every recent sync of a bucket stopped before its end
    };
    Kind kind = Kind::Unknown;
    std::optional<std::time_t> since{};     // failing, stalling: the start of the first such run in a row
    // The server's reason in one line, only for those who may read it elsewhere already: the vault's runs (stats::canViewVault) or
    // the findings (stats::canViewSystem).
    std::optional<std::string> reason{};
    std::optional<diag::Failure> failure{};   // the same as data, for the same people
};

// The states of every vault, or of one, read at once. Asked about vaults `actor` may see: it checks only who gets the reason.
class SyncStates {
public:
    explicit SyncStates(Actor actor, std::optional<std::uint32_t> vaultId = std::nullopt);
    [[nodiscard]] SyncState of(std::uint32_t vaultId) const;

private:
    Actor actor_;
    vh::stats::model::SyncTroubles troubles_;
    std::vector<unsigned int> synced_;
};

// {state, since, reason, failure}
[[nodiscard]] nlohmann::json toJson(const SyncState& state);

}
