#pragma once

#include "ops/Actor.hpp"
#include "sync/model/Policy.hpp"
#include "vault/LocalSpace.hpp"
#include "vault/model/Vault.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <string>
#include <vector>

// An S3 vault becomes hybrid, or stops being it (.claude/context/hybrid-vaults.md): ws sync.hybrid.review and
// sync.hybrid.convert, `vh vault sync hybrid`, and what ops::vaults does when a strategy is changed to or from hybrid.
//
// It moves no file: the strategy and the settings change in one transaction, or nothing does. Whatever isn't on this disk
// before isn't after, and what is to leave it does so later (vault/LocalSpaceMover.hpp).
//
// Who: vault Edit and the vault's sync settings, as for changing the strategy. Names only of what the person may see.
namespace vh::ops::hybrid {

using vh::vault::local_space::Count;

struct Entry {
    uint32_t id{};
    std::string path{};
    bool folder{true};
    Count files{};            // sealed
    Count here{};             // of those on this disk
    Count archived{};         // of the rest: in no bucket readable at once
    bool cloud{false};        // how it is stored unless somebody chooses otherwise: nothing of it is on this disk
    bool archives{false};     // its files are archived in every bucket, or new ones will be
    std::optional<std::string> fetch_cost{};   // of downloading what isn't here, at list prices
};

struct Review {
    uint32_t vault_id{};
    std::string vault_name{};
    std::string from{};                     // the strategy now; "hybrid": there is nothing to do
    std::optional<std::string> refused{};   // why it can't become one now
    std::string refused_code{};
    std::vector<Entry> entries{};           // the top-level ones the caller sees
    uint64_t hidden{};                      // and how many they don't: those are stored as is proposed
    struct Dropped {
        std::string path{};
        bool keep{};
    };
    std::vector<Dropped> settings{};        // "Keep on server" settings that end, as hybrid has none below the top level
    std::optional<uint64_t> limit{};        // the limit for this server's disk, which ends
    std::string conflict_policy{};          // which ends too; empty: there is none
    bool asks{false};                       // files aren't on this disk, or settings end: ops::vaults::update refuses it
    std::vector<std::string> archived_conditions{};
    std::string currency{};
    std::optional<std::string> unpriced{};
    std::string plan{};                     // of this list, for convert()
};
[[nodiscard]] Review review(const Actor& actor, uint32_t vaultId);

struct Ask {
    std::string plan{};
    std::map<std::string, bool> cloud{};   // by path; what isn't named is stored as proposed
    bool archived_ok{false};               // as ops::fs::local::CloudAsk
};
// Throws Refused "hybrid_plan_changed" when what the review said about settings and entries isn't so any more, and
// NeedsConfirmation "archived_only" when something that is archived is to be stored in the cloud without archived_ok.
Review convert(const Actor& actor, uint32_t vaultId, const Ask& ask);

// For ops::vaults: writes a changed policy where `before` or `after` is hybrid. Becoming one: refused "hybrid_needs_review"
// when a person has something to choose. Becoming mirror or sync: refused "hybrid_files_in_cloud" while a file isn't on this
// disk. Becoming cache: what was stored on disk is kept on this server.
void writePolicy(uint32_t vaultId, vault::model::VaultType type, const sync::model::Policy& before,
                 const std::shared_ptr<sync::model::Policy>& after);
// Refused "hybrid_files_in_cloud" when a file of a hybrid vault is only in its bucket and the vault is to use another one.
void refuseLeavingBucket(uint32_t vaultId);

[[nodiscard]] nlohmann::json toJson(const Review& review);

}
