#include "db/query/sync/Policy.hpp"
#include "db/Transactions.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/LocalPolicy.hpp"

namespace vh::db::query::sync {

Policy::PolicyPtr Policy::getSync(const unsigned int vaultId) {
    return Transactions::exec("Policy::getProxySyncConfig", [&](pqxx::work& txn) -> PolicyPtr {
        const auto type = txn.exec("SELECT type FROM vault WHERE id = " + txn.quote(vaultId)).one_field_ref().as<std::string>();

        if (type == "local")
            return std::make_shared<vh::sync::model::LocalPolicy>(
                txn.exec(pqxx::prepped{"get_fsync_config"}, vaultId).one_row_ref());

        if (type == "s3")
            return std::make_shared<vh::sync::model::RemotePolicy>(
                txn.exec(pqxx::prepped{"get_rsync_config"}, vaultId).one_row_ref());

        throw std::runtime_error("Unknown sync type: " + type);
    });
}

bool Policy::confirmMirror(const unsigned int vaultId, const std::string& hold) {
    return Transactions::exec("Policy::confirmMirror", [&](pqxx::work& txn) {
        return txn.exec("UPDATE rsync r SET mirror_hold = NULL, conflict_policy = 'keep_local' FROM sync s "
                        "WHERE s.id = r.sync_id AND s.vault_id = $1 AND r.strategy = 'mirror' AND r.mirror_hold = $2",
                        pqxx::params{vaultId, hold}).affected_rows() > 0;
    });
}

std::vector<Policy::Waiting> Policy::mirrorsWaiting() {
    return Transactions::read("Policy::mirrorsWaiting", [&](pqxx::transaction_base& txn) {
        std::vector<Waiting> out;
        for (const auto& r : txn.exec("SELECT s.vault_id, r.mirror_hold FROM rsync r JOIN sync s ON s.id = r.sync_id "
                                      "JOIN vault v ON v.id = s.vault_id WHERE r.strategy = 'mirror' "
                                      "AND r.mirror_hold IS NOT NULL AND v.deleted_at IS NULL ORDER BY s.vault_id"))
            out.push_back({.vault_id = r[0].as<unsigned int>(), .hold = r[1].as<std::string>()});
        return out;
    });
}

void Policy::reportSyncStarted(const unsigned int syncId) {
    Transactions::exec("Policy::reportSyncStarted", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"report_sync_started"}, syncId);
    });
}

void Policy::reportSyncSuccess(const unsigned int syncId) {
    Transactions::exec("Policy::reportSyncSuccess", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"report_sync_success"}, syncId);
    });
}

}
