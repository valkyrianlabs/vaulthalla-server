#include "db/query/fs/DirectoryTier.hpp"

#include "db/Transactions.hpp"

#include <atomic>

namespace vh::db::query::fs {

namespace {
std::atomic<uint64_t> directoryTierEpoch{1};
}

std::vector<DirectoryTier::Row> DirectoryTier::list(const uint32_t vaultId) {
    return Transactions::read("DirectoryTier::list", [&](pqxx::transaction_base& txn) {
        std::vector<Row> rows;
        for (const auto& r : txn.exec("SELECT t.directory_id, e.path, t.tier_id FROM directory_storage_tier t "
                                      "JOIN fs_entry e ON e.id = t.directory_id WHERE e.vault_id = $1 ORDER BY e.path",
                                      pqxx::params{vaultId}))
            rows.push_back({.directory_id = r[0].as<uint32_t>(), .path = r[1].as<std::string>(),
                            .tier_id = r[2].as<std::string>()});
        return rows;
    });
}

bool DirectoryTier::set(const uint32_t directoryId, const std::string& tierId) {
    const bool done = Transactions::exec("DirectoryTier::set", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO directory_storage_tier (directory_id, tier_id) "
                        "SELECT fs_entry_id, $2 FROM directories WHERE fs_entry_id = $1 "
                        "ON CONFLICT (directory_id) DO UPDATE SET tier_id = EXCLUDED.tier_id",
                        pqxx::params{directoryId, tierId})
                   .affected_rows() > 0;
    });
    changed();
    return done;
}

void DirectoryTier::clear(const uint32_t directoryId) {
    Transactions::exec("DirectoryTier::clear", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM directory_storage_tier WHERE directory_id = $1", pqxx::params{directoryId});
    });
    changed();
}

uint64_t DirectoryTier::epoch() noexcept { return directoryTierEpoch.load(); }
void DirectoryTier::changed() noexcept { ++directoryTierEpoch; }

}
