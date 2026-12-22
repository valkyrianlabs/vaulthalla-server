#include "db/query/vault/Remote.hpp"

#include "db/Transactions.hpp"
#include "db/query/recovery/Usage.hpp"

#include <pqxx/result>

#include <stdexcept>

namespace vh::db::query::vault {

std::optional<RemoteRef> Remote::find(pqxx::work& txn, const uint32_t vaultId) {
    const auto res = txn.exec("SELECT id FROM vault_remote WHERE vault_id = $1", pqxx::params{vaultId});
    if (res.empty()) return std::nullopt;
    return RemoteRef{.vault_id = vaultId, .id = res.one_field_ref().as<uint32_t>()};   // throws for a second one
}

std::optional<RemoteRef> Remote::find(const uint32_t vaultId) {
    return Transactions::exec("Remote::find", [&](pqxx::work& txn) { return find(txn, vaultId); });
}

RemoteRef Remote::only(pqxx::work& txn, const uint32_t vaultId) {
    if (const auto remote = find(txn, vaultId)) return *remote;
    throw std::runtime_error("vault " + std::to_string(vaultId) + " has no remote");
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
