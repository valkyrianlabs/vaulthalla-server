#pragma once

#include "vault/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <pqxx/transaction>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// vault_remote (migration 203): the buckets of a vault, one row each. A vault has at most one for now (the unique index
// vault_remote_one_per_vault).
namespace vh::db::query::vault {

// A vault row with its s3 row, as Vault and S3Vault read them; Remote::load adds an S3 vault's remotes. `v` and `s` name
// the two tables.
inline constexpr const char* kSelectVault =
    "SELECT v.*, s.encrypt_upstream, s.storage_layout FROM vault v LEFT JOIN s3 s ON s.vault_id = v.id ";

class Remote {
public:
    // The vault's remotes in the order they were added; empty for a vault without any (local, or detached).
    [[nodiscard]] static std::vector<RemoteRef> list(uint32_t vaultId);
    [[nodiscard]] static std::vector<RemoteRef> list(pqxx::work& txn, uint32_t vaultId);
    // Reads the remotes of every S3 vault among these into its model.
    static void load(pqxx::work& txn, const std::vector<std::shared_ptr<::vh::vault::model::Vault>>& vaults);
    // For what works with one bucket only (design/storage/several-buckets.md, group D): throws std::runtime_error
    // unless the vault has exactly one remote.
    [[nodiscard]] static RemoteRef only(uint32_t vaultId);
    [[nodiscard]] static RemoteRef only(pqxx::work& txn, uint32_t vaultId);

    // Binds the vault to a bucket. A vault that has a remote keeps its row (and everything recorded for it): a key or
    // bucket change edits it, and forgets the capability probe, which was another bucket's. Another vault's
    // (api_key_id, bucket) fails the unique constraint; ops refuse it first.
    static RemoteRef bind(pqxx::work& txn, uint32_t vaultId, uint32_t apiKeyId, const std::string& bucket,
                          const std::optional<std::string>& storageTierId);

    // Removes a remote with everything that describes its bucket: index, manifest state, baselines, access, directory
    // tiers. Its history stays with the vault, without a remote: object versions (key retirement asks for them), usage
    // (added to the day's row for no remote) and sync events.
    static void remove(pqxx::work& txn, RemoteRef remote);
};

}
