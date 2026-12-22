#include "db/query/fs/DirectoryTier.hpp"

#include "db/Transactions.hpp"

#include <atomic>

namespace vh::db::query::fs {

namespace {
std::atomic<uint64_t> directoryTierEpoch{1};
}

std::vector<DirectoryTier::Row> DirectoryTier::list(const RemoteRef remote) {
    return Transactions::read("DirectoryTier::list", [&](pqxx::transaction_base& txn) {
        std::vector<Row> rows;
        for (const auto& r : txn.exec("SELECT t.directory_id, e.path, t.tier_id FROM directory_storage_tier t "
                                      "JOIN fs_entry e ON e.id = t.directory_id WHERE t.remote_id = $1 ORDER BY e.path",
                                      pqxx::params{remote.id}))
            rows.push_back({.directory_id = r[0].as<uint32_t>(), .path = r[1].as<std::string>(),
                            .tier_id = r[2].as<std::string>()});
        return rows;
    });
}

bool DirectoryTier::set(const RemoteRef remote, const uint32_t directoryId, const std::string& tierId) {
    const bool done = Transactions::exec("DirectoryTier::set", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO directory_storage_tier (directory_id, remote_id, tier_id) "
                        "SELECT d.fs_entry_id, $3, $2 FROM directories d JOIN fs_entry e ON e.id = d.fs_entry_id "
                        "WHERE d.fs_entry_id = $1 AND e.vault_id = $4 "
                        "ON CONFLICT (directory_id, remote_id) DO UPDATE SET tier_id = EXCLUDED.tier_id",
                        pqxx::params{directoryId, tierId, remote.id, remote.vault_id})
                   .affected_rows() > 0;
    });
    changed();
    return done;
}

void DirectoryTier::clear(const RemoteRef remote, const uint32_t directoryId) {
    Transactions::exec("DirectoryTier::clear", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM directory_storage_tier WHERE directory_id = $1 AND remote_id = $2",
                 pqxx::params{directoryId, remote.id});
    });
    changed();
}

uint64_t DirectoryTier::epoch() noexcept { return directoryTierEpoch.load(); }
void DirectoryTier::changed() noexcept { ++directoryTierEpoch; }

}
