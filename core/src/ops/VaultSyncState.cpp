#include "ops/VaultSyncState.hpp"

#include "ops/Stats.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <utility>

namespace vh::ops::vaults {

namespace {

using SyncRuns = db::query::sync::Event;

std::string inOneLine(const std::string& text) {
    std::string out;
    for (const unsigned char c : text) {
        if (!std::isspace(c)) out.push_back(static_cast<char>(c));
        else if (!out.empty() && out.back() != ' ') out.push_back(' ');
    }
    if (out.ends_with(' ')) out.pop_back();
    return out;
}

}

SyncStates::SyncStates(Actor actor, const std::optional<std::uint32_t> vaultId)
    : actor_(std::move(actor)), troubles_(vh::stats::model::SyncTroubles::now(vaultId)), synced_(SyncRuns::vaultsSynced(vaultId)) {}

SyncState SyncStates::of(const std::uint32_t vaultId) const {
    const auto told = [&](const SyncState::Kind kind, const std::optional<std::time_t> since, const std::string& why,
                          const std::optional<diag::Failure>& failure) {
        SyncState out{.kind = kind, .since = since};
        if (!stats::canViewVault(actor_, vaultId) && !stats::canViewSystem(actor_)) return out;
        if (const auto line = inOneLine(why); !line.empty()) out.reason = line;
        out.failure = failure;
        return out;
    };
    if (const auto it = std::ranges::find(troubles_.failing, vaultId, &SyncRuns::Failing::vault_id); it != troubles_.failing.end())
        return told(SyncState::Kind::Failing, it->since, it->error.value_or(""), it->failure);
    // Of several buckets the one that has stalled longest.
    const SyncRuns::Stalling* stalling = nullptr;
    for (const auto& bucket : troubles_.stalling)
        if (bucket.vault_id == vaultId && (!stalling || bucket.since < stalling->since)) stalling = &bucket;
    if (stalling) return told(SyncState::Kind::Stalling, stalling->since, vh::stats::model::stallReason(*stalling), stalling->failure);
    if (std::ranges::contains(troubles_.told_elsewhere, vaultId) || !std::ranges::contains(synced_, vaultId)) return {};
    return {.kind = SyncState::Kind::Ok};
}

nlohmann::json toJson(const SyncState& state) {
    const auto* word = state.kind == SyncState::Kind::Failing    ? "failing"
                       : state.kind == SyncState::Kind::Stalling ? "stalling"
                       : state.kind == SyncState::Kind::Ok       ? "ok"
                                                                 : "unknown";
    return {{"state", word},
            {"since", state.since ? nlohmann::json(static_cast<std::int64_t>(*state.since)) : nlohmann::json(nullptr)},
            {"reason", state.reason ? nlohmann::json(*state.reason) : nlohmann::json(nullptr)},
            {"failure", diag::orNull(state.failure)}};
}

}
