#include "db/query/vault/Remote.hpp"

#include "db/Transactions.hpp"
#include "db/query/recovery/Usage.hpp"
#include "vault/model/S3Vault.hpp"

#include <pqxx/result>

#include <stdexcept>
#include <unordered_map>

namespace vh::db::query::vault {

std::vector<RemoteRef> Remote::list(pqxx::work& txn, const uint32_t vaultId) {
    std::vector<RemoteRef> out;
    for (const auto& row : txn.exec("SELECT id FROM vault_remote WHERE vault_id = $1 ORDER BY id",
                                    pqxx::params{vaultId}))
        out.push_back({.vault_id = vaultId, .id = row[0].as<uint32_t>()});
    return out;
}

std::vector<RemoteRef> Remote::list(const uint32_t vaultId) {
    return Transactions::exec("Remote::list", [&](pqxx::work& txn) { return list(txn, vaultId); });
}

void Remote::load(pqxx::work& txn, const std::vector<std::shared_ptr<::vh::vault::model::Vault>>& vaults) {
    std::unordered_map<uint32_t, ::vh::vault::model::S3Vault*> byId;
    std::vector<uint32_t> ids;
    for (const auto& vault : vaults)
        if (auto* s3 = dynamic_cast<::vh::vault::model::S3Vault*>(vault.get())) {
            byId[s3->id] = s3;
            ids.push_back(s3->id);
        }
    if (ids.empty()) return;
    for (const auto& row : txn.exec("SELECT id, vault_id, api_key_id, bucket, storage_tier_id FROM vault_remote "
                                    "WHERE vault_id = ANY($1) ORDER BY id", pqxx::params{ids}))
        byId.at(row["vault_id"].as<uint32_t>())
            ->remotes.push_back({.id = row["id"].as<uint32_t>(), .api_key_id = row["api_key_id"].as<uint32_t>(),
                                 .bucket = row["bucket"].as<std::string>(),
                                 .storage_tier_id = row["storage_tier_id"].as<std::optional<std::string>>()});
}

RemoteRef Remote::only(pqxx::work& txn, const uint32_t vaultId) {
    const auto remotes = list(txn, vaultId);
    if (remotes.size() == 1) return remotes.front();
    throw std::runtime_error("vault " + std::to_string(vaultId) +
                             (remotes.empty() ? " has no remote" : " has several remotes"));
}

RemoteRef Remote::only(const uint32_t vaultId) {
    return Transactions::exec("Remote::only", [&](pqxx::work& txn) { return only(txn, vaultId); });
}

RemoteRef Remote::bind(pqxx::work& txn, const uint32_t vaultId, const uint32_t apiKeyId, const std::string& bucket,
                       const std::optional<std::string>& storageTierId) {
    const auto res = txn.exec(pqxx::prepped{"bind_vault_remote"}, pqxx::params{vaultId, apiKeyId, bucket, storageTierId});
    return {.vault_id = vaultId, .id = res.one_field_ref().as<uint32_t>()};
}

void Remote::remove(pqxx::work& txn, const RemoteRef remote) {
    const pqxx::params id{remote.id};
    // Locked first: a usage flush or a pass that names the remote waits for the end of this transaction.
    if (txn.exec("SELECT 1 FROM vault_remote WHERE id = $1 FOR UPDATE", id).empty()) return;
    recovery::Usage::keepWithoutRemote(txn, remote);
    txn.exec("UPDATE upstream_object_version SET remote_id = NULL WHERE remote_id = $1", id);
    txn.exec("UPDATE sync_event SET remote_id = NULL WHERE remote_id = $1", id);
    txn.exec("DELETE FROM vault_remote WHERE id = $1", id);
}

}
