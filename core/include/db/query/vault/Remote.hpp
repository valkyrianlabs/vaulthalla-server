#pragma once

#include "vault/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <pqxx/transaction>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// vault_remote (migrations 203 and 204): the buckets of a vault, one row each.
namespace vh::db::query::vault {

// A vault row with its s3 row, as Vault and S3Vault read them; Remote::load adds an S3 vault's remotes. `v` and `s` name
// the two tables.
inline constexpr const char* kSelectVault =
    "SELECT v.*, s.encrypt_upstream, s.storage_layout, s.local_limit_bytes, s.local_bytes FROM vault v LEFT JOIN s3 s ON s.vault_id = v.id ";

class Remote {
public:
    // The vault's remotes in the order they were added; empty for a vault without any (local, or detached).
    [[nodiscard]] static std::vector<RemoteRef> list(uint32_t vaultId);
    [[nodiscard]] static std::vector<RemoteRef> list(pqxx::work& txn, uint32_t vaultId);
    // Reads the remotes of every S3 vault among these into its model.
    static void load(pqxx::work& txn, const std::vector<std::shared_ptr<::vh::vault::model::Vault>>& vaults);
    // For what works with one bucket only (design/storage/several-buckets.md, group D): throws unless the vault has
    // exactly one remote (vault::remotes::Several when it has more).
    [[nodiscard]] static RemoteRef only(uint32_t vaultId);
    [[nodiscard]] static RemoteRef only(pqxx::work& txn, uint32_t vaultId);

    // A new remote of the vault: its key, bucket, tier, name, read rank and state. Without a name it gets its provider's
    // short one ("b2"; "b2-2" when the vault has a b2). A bucket another remote is bound to with the same key fails the
    // unique constraint; whoever adds one refuses it first, also through another key (vault::remotes::requireAddable).
    static RemoteRef insert(pqxx::work& txn, uint32_t vaultId, const ::vh::vault::model::VaultRemote& remote);
    // insert, for a vault that has remotes. nullopt: it has `most` of them already, or none any more.
    [[nodiscard]] static std::optional<RemoteRef> add(uint32_t vaultId, const ::vh::vault::model::VaultRemote& remote,
                                                      std::size_t most);
    // A key, bucket or tier change of an existing remote. It keeps its row and everything recorded for it, except the
    // capability probe when the key or bucket changed: that was another bucket's.
    static void update(pqxx::work& txn, RemoteRef remote, uint32_t apiKeyId, const std::string& bucket,
                       const std::optional<std::string>& storageTierId);
    // The one bucket of a vault: updates its remote, or makes its first. Throws when it has several.
    static RemoteRef bind(pqxx::work& txn, uint32_t vaultId, uint32_t apiKeyId, const std::string& bucket,
                          const std::optional<std::string>& storageTierId);

    // Every use of a bucket of that name, by a remote or a running attach: the vault and the API key.
    [[nodiscard]] static std::vector<std::pair<uint32_t, uint32_t>> holdersOf(const std::string& bucket);

    // Active also records when it became so, the first time.
    static void setState(RemoteRef remote, ::vh::vault::model::RemoteState state);
    // From filling to active. False: it isn't filling (any more), and nothing changed.
    [[nodiscard]] static bool finishFilling(RemoteRef remote);
    static void setReadRank(RemoteRef remote, std::optional<int> rank);

    // Removes a remote with everything that describes its bucket: index, manifest state, baselines, access, directory
    // tiers. Its history stays with the vault, without a remote: object versions (key retirement asks for them), usage
    // (added to the day's row for no remote) and sync events.
    static void remove(pqxx::work& txn, RemoteRef remote);
};

}
