#pragma once

#include "Vault.hpp"
#include "RemoteRef.hpp"
#include <string>
#include <nlohmann/json_fwd.hpp>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string_view>
#include <vector>
#include "db/Fwd.hpp"

namespace vh::vault::model {

// s3.storage_layout (design/encryption/01-provider-blind-storage.md §4.6): how the vault's objects sit in the bucket.
// Internal and versioned, never a user choice: it follows encrypt_upstream (the database CHECK ties them), and only the
// layout migration (WS1-c) moves a vault between path_v0 and opaque_v1.
//   Transparent  readable keys, plaintext objects (encrypt_upstream = false)
//   PathV0       path keys, legacy GCM objects, plaintext index (encrypt_upstream = true; today's layout)
//   OpaqueV1     opaque `o/<file uid>` keys (encrypt_upstream = true): every new encrypting vault since the restore
//                drill passed (#371). Existing path_v0 vaults keep their layout until the layout migration (WS1-c).
enum class StorageLayout { Transparent, PathV0, OpaqueV1 };

[[nodiscard]] std::string_view to_string(StorageLayout layout);                 // "transparent", "path_v0", "opaque_v1"
[[nodiscard]] StorageLayout storageLayoutFromString(std::string_view text);     // throws std::invalid_argument
[[nodiscard]] std::string_view describe(StorageLayout layout);                  // for status output
// The layout an existing vault gets when its encrypt_upstream changes: transparent or path_v0 (moving an existing
// vault into opaque_v1 is the layout migration's job, WS1-c).
[[nodiscard]] StorageLayout layoutFor(bool encryptUpstream);
// The layout a new vault is created with: opaque_v1 when it encrypts upstream (spec 01 §4.6, #371), else transparent.
[[nodiscard]] StorageLayout layoutForNewVault(bool encryptUpstream);
// Test seam (test mode only): new encrypting vaults get `layout` (path_v0) instead, so the suites of the path_v0 data
// plane, which existing vaults still use until WS1-c, keep exercising it. nullopt restores the product's default.
void setNewEncryptingLayoutForTesting(std::optional<StorageLayout> layout);

// Where a remote is in its life (vault_remote.state, migration 204):
//   Filling   added, and not holding everything yet: its passes send what is missing
//   Active    holds everything, as far as its last pass knows
//   Paused    no pass runs and nothing is read from it
//   Removing  being taken away: no pass runs
enum class RemoteState { Filling, Active, Paused, Removing };
[[nodiscard]] std::string_view to_string(RemoteState state);              // "filling", "active", "paused", "removing"
[[nodiscard]] RemoteState remoteStateFromString(std::string_view text);   // throws std::invalid_argument

// One bucket of a vault: its vault_remote row (migrations 203 and 204).
struct VaultRemote {
    // Set from the row and by Vault::upsertVault, never taken from a request. 0: not stored yet.
    uint32_t id{};
    uint32_t api_key_id{};
    std::string bucket{};
    std::optional<std::string> storage_tier_id{};
    // Unique within the vault. Empty: the database gives a new remote its provider's short name.
    std::string name{};
    std::optional<int> read_rank{};   // lowest first; nullopt: by price, then by age
    RemoteState state{RemoteState::Active};
    std::time_t added_at{};
    std::optional<std::time_t> active_at{};
};

struct S3Vault : Vault {
    // The vault's buckets in the order they were added. db::query::vault::Vault loads them beside the vault's row.
    std::vector<VaultRemote> remotes;
    bool encrypt_upstream{true};
    // Read-only: stored by Vault::upsertVault from encrypt_upstream, never taken from a request.
    StorageLayout storage_layout{StorageLayout::PathV0};
    // How much of it may stay on this server's disk, and what the last check of that found there (vault/LocalSpace.hpp).
    // Set by db::query::fs::LocalSpace alone; never taken from a request here.
    std::optional<uint64_t> local_limit_bytes{};
    std::optional<uint64_t> local_bytes{};

    S3Vault() = default;
    S3Vault(const std::string& name, uint32_t apiKeyID, std::string bucketName);
    explicit S3Vault(pqxx::row_ref row);

    // What the single api_key_id, bucket and storage_tier_id of the contract, the CLI and the console show: the remote
    // that was there first; an empty one for a vault without any.
    [[nodiscard]] const VaultRemote& firstRemote() const noexcept;
    [[nodiscard]] std::string bucketNames() const;   // of every remote, with commas, for a sentence
    // For what works with one bucket only (design/storage/several-buckets.md, group D) and for a request that can't say
    // which bucket it means: throws (remotes::requireSingle, vault/Remotes.hpp) unless the vault has exactly one.
    [[nodiscard]] const VaultRemote& onlyRemote() const;
    [[nodiscard]] VaultRemote& onlyRemote();
    [[nodiscard]] RemoteRef refOf(const VaultRemote& remote) const noexcept { return {.vault_id = id,
                                                                                      .id = remote.id}; }
};

void to_json(nlohmann::json& j, const VaultRemote& r);
void to_json(nlohmann::json& j, const S3Vault& v);
void from_json(const nlohmann::json& j, S3Vault& v);

}
