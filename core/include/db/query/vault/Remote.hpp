#pragma once

#include "vault/model/RemoteRef.hpp"

#include <pqxx/transaction>

#include <cstdint>
#include <optional>
#include <string>

// vault_remote (migration 203): the buckets of a vault, one row each. A vault has at most one for now (the unique index
// vault_remote_one_per_vault).
namespace vh::db::query::vault {

// A vault row with its s3 row and its remote, as Vault and S3Vault read them. `v`, `s` and `r` name the three tables.
inline constexpr const char* kSelectVault =
    "SELECT v.*, s.encrypt_upstream, s.storage_layout, r.id AS remote_id, r.api_key_id, r.bucket, r.storage_tier_id "
    "FROM vault v LEFT JOIN s3 s ON s.vault_id = v.id LEFT JOIN vault_remote r ON r.vault_id = v.id ";

class Remote {
public:
    // The vault's remote; nullopt for a vault without one (local, or detached).
    [[nodiscard]] static std::optional<RemoteRef> find(uint32_t vaultId);
    [[nodiscard]] static std::optional<RemoteRef> find(pqxx::work& txn, uint32_t vaultId);
    // The one remote of a vault that must have one; throws std::runtime_error without. Its callers are the places that
    // have to say which remote they mean before a vault may have several.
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
