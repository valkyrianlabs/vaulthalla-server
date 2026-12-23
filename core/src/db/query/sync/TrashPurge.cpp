#include "db/query/sync/TrashPurge.hpp"

#include "db/Transactions.hpp"

#include <pqxx/result>

namespace vh::db::query::sync {

std::unordered_map<uint32_t, bool> TrashPurge::deletedIn(const RemoteRef remote) {
    return Transactions::read("TrashPurge::deletedIn", [&](pqxx::transaction_base& txn) {
        std::unordered_map<uint32_t, bool> out;
        for (const auto& row : txn.exec("SELECT trash_id, purged_at IS NOT NULL FROM trash_remote_purge WHERE remote_id = $1",
                                        pqxx::params{remote.id}))
            out.emplace(row[0].as<uint32_t>(), row[1].as<bool>());
        return out;
    });
}

void TrashPurge::noteDeleted(const RemoteRef remote, const uint32_t trashId) {
    Transactions::exec("TrashPurge::noteDeleted", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO trash_remote_purge (trash_id, remote_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                 pqxx::params{trashId, remote.id});
    });
}

void TrashPurge::notePublished(const RemoteRef remote) {
    Transactions::exec("TrashPurge::notePublished", [&](pqxx::work& txn) {
        txn.exec("UPDATE trash_remote_purge SET purged_at = CURRENT_TIMESTAMP WHERE remote_id = $1 AND purged_at IS NULL",
                 pqxx::params{remote.id});
    });
}

void TrashPurge::finish(const uint32_t vaultId) {
    Transactions::exec("TrashPurge::finish", [&](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed t SET deleted_at = NOW() WHERE t.vault_id = $1 AND t.deleted_at IS NULL "
                 "AND EXISTS (SELECT 1 FROM trash_remote_purge p WHERE p.trash_id = t.id) "
                 "AND NOT EXISTS (SELECT 1 FROM vault_remote r WHERE r.vault_id = t.vault_id AND NOT EXISTS "
                 "  (SELECT 1 FROM trash_remote_purge p WHERE p.trash_id = t.id AND p.remote_id = r.id "
                 "   AND p.purged_at IS NOT NULL))",
                 pqxx::params{vaultId});
        txn.exec("DELETE FROM trash_remote_purge p USING files_trashed t "
                 "WHERE p.trash_id = t.id AND t.vault_id = $1 AND t.deleted_at IS NOT NULL",
                 pqxx::params{vaultId});
    });
}

}
