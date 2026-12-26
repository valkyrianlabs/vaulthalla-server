#pragma once

#include "ops/Actor.hpp"
#include "storage/Fwd.hpp"
#include "sync/model/RemotePolicy.hpp"

#include <cstdint>
#include <ctime>
#include <functional>
#include <nlohmann/json_fwd.hpp>
#include <optional>
#include <string>
#include <vector>

// What a mirror that waits (RemotePolicy::MirrorHold) would do to its bucket once somebody confirms it: ws
// sync.mirror.review and sync.mirror.confirm, `vh vault sync mirror`. From the server's records: asking makes no request to
// the provider.
//
// Who: vault Edit and the vault's sync settings, as for changing the strategy. Names only of what the person may see.
namespace vh::ops::mirror_direction {

inline constexpr std::size_t kNamed = 100;

struct Item {
    std::string path;
    uint64_t bytes{};
};
struct Group {
    uint64_t files{}, bytes{};
    std::vector<Item> first;   // up to kNamed, by path
};

struct Review {
    uint32_t vault_id{};
    std::string vault_name;
    std::optional<std::string> hold;     // "bucket" | "both"; nullopt: it doesn't wait for anything
    std::optional<std::string> was;      // the conflict policy it had, while it waits
    Group deletes;    // objects in the bucket that no file of the vault has
    Group replaces;   // objects that aren't what this server put there, or that it can't tell
    Group sends;      // files the bucket lacks, which it sends only then
    bool names_hidden{};                 // some names are left out: the person may not see them
    std::optional<std::time_t> listed_at;   // the bucket's last complete list
    std::string plan;                    // names exactly this list
};

// Whether the person may be told a vault's names (ops/SyncStatus.hpp).
using Names = std::function<bool(const vault::model::Vault&)>;

[[nodiscard]] Review review(const Actor& actor, uint32_t vaultId, const Names& names = {});
// Refused (mirror_plan_changed) when the list isn't the one `plan` names any more.
Review confirm(const Actor& actor, uint32_t vaultId, const std::string& plan, const Names& names = {});

// What a vault that becomes a mirror waits for: nothing when its bucket holds only what this server put there.
[[nodiscard]] sync::model::RemotePolicy::MirrorHold holdFor(const std::shared_ptr<storage::CloudEngine>& engine);

[[nodiscard]] nlohmann::json toJson(const Review& review);

}
