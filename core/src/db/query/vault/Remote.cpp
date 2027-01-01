#include "db/query/vault/Remote.hpp"

#include "db/Transactions.hpp"
#include "db/query/recovery/Usage.hpp"
#include "vault/Remotes.hpp"
#include "vault/model/S3Vault.hpp"

#include <pqxx/result>

#include <set>
#include <stdexcept>
#include <string>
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
    for (const auto& row : txn.exec("SELECT id, vault_id, api_key_id, bucket, storage_tier_id, name, read_rank, "
                                    "       state, EXTRACT(EPOCH FROM added_at)::bigint AS added, "
                                    "       EXTRACT(EPOCH FROM active_at)::bigint AS active FROM vault_remote "
                                    "WHERE vault_id = ANY($1) ORDER BY id", pqxx::params{ids}))
        byId.at(row["vault_id"].as<uint32_t>())
            ->remotes.push_back({.id = row["id"].as<uint32_t>(), .api_key_id = row["api_key_id"].as<uint32_t>(),
                                 .bucket = row["bucket"].as<std::string>(),
                                 .storage_tier_id = row["storage_tier_id"].as<std::optional<std::string>>(),
                                 .name = row["name"].as<std::string>(),
                                 .read_rank = row["read_rank"].as<std::optional<int>>(),
                                 .state = ::vh::vault::model::remoteStateFromString(row["state"].as<std::string>()),
                                 .added_at = row["added"].as<std::time_t>(),
                                 .active_at = row["active"].as<std::optional<std::time_t>>()});
}

RemoteRef Remote::only(pqxx::work& txn, const uint32_t vaultId) {
    const auto remotes = list(txn, vaultId);
    if (remotes.size() == 1) return remotes.front();
    ::vh::vault::remotes::requireAtMostOne(vaultId, remotes.size());
    throw std::runtime_error("vault " + std::to_string(vaultId) + " has no remote");
}

RemoteRef Remote::only(const uint32_t vaultId) {
    return Transactions::exec("Remote::only", [&](pqxx::work& txn) { return only(txn, vaultId); });
}

RemoteRef Remote::insert(pqxx::work& txn, const uint32_t vaultId, const ::vh::vault::model::VaultRemote& remote) {
    auto name = remote.name;
    if (name.empty()) {
        const auto shortName = txn.exec("SELECT vh_remote_short_name(provider) FROM api_keys WHERE id = $1",
                                        pqxx::params{remote.api_key_id});
        if (shortName.empty())
            throw std::invalid_argument("API key " + std::to_string(remote.api_key_id) + " does not exist");
        std::set<std::string> taken;
        for (const auto& row : txn.exec("SELECT name FROM vault_remote WHERE vault_id = $1", pqxx::params{vaultId}))
            taken.insert(row[0].as<std::string>());
        const auto base = shortName[0][0].as<std::string>();
        name = base;
        for (unsigned int n = 2; taken.contains(name); ++n) name = base + "-" + std::to_string(n);
    }
    const auto state = std::string(::vh::vault::model::to_string(remote.state));
    const auto res = txn.exec(
        "INSERT INTO vault_remote (vault_id, api_key_id, bucket, storage_tier_id, name, read_rank, state, active_at) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $7 = 'active' THEN CURRENT_TIMESTAMP END) RETURNING id",
        pqxx::params{vaultId, remote.api_key_id, remote.bucket, remote.storage_tier_id, name, remote.read_rank, state});
    return {.vault_id = vaultId, .id = res.one_field_ref().as<uint32_t>()};
}

std::optional<RemoteRef> Remote::add(const uint32_t vaultId, const ::vh::vault::model::VaultRemote& remote,
                                     const std::size_t most) {
    return Transactions::exec("Remote::add", [&](pqxx::work& txn) -> std::optional<RemoteRef> {
        txn.exec("SELECT 1 FROM vault WHERE id = $1 FOR UPDATE", pqxx::params{vaultId});
        const auto held = list(txn, vaultId).size();
        if (held == 0 || held >= most) return std::nullopt;
        return insert(txn, vaultId, remote);
    });
}

// The runs so far ran against the bucket the remote has now: those of older servers don't say so themselves yet.
static void nameBucketOfRuns(pqxx::work& txn, const uint32_t remoteId) {
    txn.exec("UPDATE sync_event e SET bucket = r.bucket FROM vault_remote r "
             "WHERE r.id = $1 AND e.vault_id = r.vault_id AND e.remote_id = r.id AND e.bucket IS NULL", pqxx::params{remoteId});
}

void Remote::update(pqxx::work& txn, const RemoteRef remote, const uint32_t apiKeyId, const std::string& bucket,
                    const std::optional<std::string>& storageTierId) {
    if (!txn.exec("SELECT 1 FROM vault_remote WHERE vault_id = $1 AND id = $2 AND bucket <> $3",
                  pqxx::params{remote.vault_id, remote.id, bucket}).empty())
        nameBucketOfRuns(txn, remote.id);
    const auto res = txn.exec(pqxx::prepped{"update_vault_remote"},
                              pqxx::params{remote.vault_id, remote.id, apiKeyId, bucket, storageTierId});
    if (res.affected_rows() == 0)
        throw std::runtime_error("vault " + std::to_string(remote.vault_id) + " has no remote " +
                                 std::to_string(remote.id));
}

RemoteRef Remote::bind(pqxx::work& txn, const uint32_t vaultId, const uint32_t apiKeyId, const std::string& bucket,
                       const std::optional<std::string>& storageTierId) {
    const auto remotes = list(txn, vaultId);
    if (remotes.empty())
        return insert(txn, vaultId, {.id = 0, .api_key_id = apiKeyId, .bucket = bucket,
                                     .storage_tier_id = storageTierId});
    const auto remote = only(txn, vaultId);
    update(txn, remote, apiKeyId, bucket, storageTierId);
    return remote;
}

std::vector<std::pair<uint32_t, uint32_t>> Remote::holdersOf(const std::string& bucket) {
    return Transactions::read("Remote::holdersOf", [&](pqxx::transaction_base& txn) {
        std::vector<std::pair<uint32_t, uint32_t>> out;
        for (const auto& row : txn.exec(
                 "SELECT vault_id, api_key_id FROM vault_remote WHERE bucket = $1 "
                 "UNION SELECT vault_id, api_key_id FROM vault_remote_attach WHERE bucket = $1 "
                 "AND api_key_id IS NOT NULL AND state NOT IN ('aborted', 'done') ORDER BY 1, 2",
                 pqxx::params{bucket}))
            out.emplace_back(row[0].as<uint32_t>(), row[1].as<uint32_t>());
        return out;
    });
}

void Remote::setState(const RemoteRef remote, const ::vh::vault::model::RemoteState state) {
    Transactions::exec("Remote::setState", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault_remote SET state = $2, "
                 "active_at = CASE WHEN $2 = 'active' THEN COALESCE(active_at, CURRENT_TIMESTAMP) ELSE active_at END "
                 "WHERE id = $1",
                 pqxx::params{remote.id, std::string(::vh::vault::model::to_string(state))});
    });
}

bool Remote::finishFilling(const RemoteRef remote) {
    return Transactions::exec("Remote::finishFilling", [&](pqxx::work& txn) {
        return txn.exec("UPDATE vault_remote SET state = 'active', active_at = COALESCE(active_at, CURRENT_TIMESTAMP) "
                        "WHERE id = $1 AND state = 'filling'", pqxx::params{remote.id}).affected_rows() > 0;
    });
}

void Remote::setReadRank(const RemoteRef remote, const std::optional<int> rank) {
    Transactions::exec("Remote::setReadRank", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault_remote SET read_rank = $2 WHERE id = $1", pqxx::params{remote.id, rank});
    });
}

void Remote::remove(pqxx::work& txn, const RemoteRef remote) {
    const pqxx::params id{remote.id};
    // Locked first: a usage flush or a pass that names the remote waits for the end of this transaction.
    if (txn.exec("SELECT 1 FROM vault_remote WHERE id = $1 FOR UPDATE", id).empty()) return;
    recovery::Usage::keepWithoutRemote(txn, remote);
    txn.exec("UPDATE upstream_object_version SET remote_id = NULL WHERE remote_id = $1", id);
    nameBucketOfRuns(txn, remote.id);
    txn.exec("UPDATE sync_event SET remote_id = NULL WHERE remote_id = $1", id);
    txn.exec("DELETE FROM vault_remote WHERE id = $1", id);
}

}
