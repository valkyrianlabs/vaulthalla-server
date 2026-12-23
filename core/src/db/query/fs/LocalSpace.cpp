#include "db/query/fs/LocalSpace.hpp"

#include "db/Transactions.hpp"

namespace vh::db::query::fs {

std::vector<LocalSpace::Pin> LocalSpace::pins(const uint32_t vaultId) {
    return Transactions::read("LocalSpace::pins", [&](pqxx::transaction_base& txn) {
        std::vector<Pin> rows;
        for (const auto& r : txn.exec("SELECT p.entry_id, e.path, p.keep FROM local_pin p JOIN fs_entry e ON e.id = p.entry_id "
                                      "WHERE e.vault_id = $1 ORDER BY e.path", pqxx::params{vaultId}))
            rows.push_back({.entry_id = r[0].as<uint32_t>(), .path = r[1].as<std::string>(), .keep = r[2].as<bool>()});
        return rows;
    });
}

bool LocalSpace::setPin(const uint32_t vaultId, const uint32_t entryId, const bool keep) {
    return Transactions::exec("LocalSpace::setPin", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO local_pin (entry_id, keep) SELECT id, $3 FROM fs_entry WHERE id = $1 AND vault_id = $2 "
                        "ON CONFLICT (entry_id) DO UPDATE SET keep = EXCLUDED.keep",
                        pqxx::params{entryId, vaultId, keep})
                   .affected_rows() > 0;
    });
}

void LocalSpace::clearPin(const uint32_t entryId) {
    Transactions::exec("LocalSpace::clearPin", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM local_pin WHERE entry_id = $1", pqxx::params{entryId});
    });
}

void LocalSpace::passPin(pqxx::work& txn, const uint32_t fromEntry, const uint32_t toEntry) {
    txn.exec("INSERT INTO local_pin (entry_id, keep) SELECT $2, keep FROM local_pin WHERE entry_id = $1 "
             "ON CONFLICT (entry_id) DO NOTHING", pqxx::params{fromEntry, toEntry});
}

void LocalSpace::noteUse(const uint32_t fileId, const std::time_t at) {
    Transactions::exec("LocalSpace::noteUse", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO file_local_use (file_id, last_used_at) SELECT fs_entry_id, to_timestamp($2) FROM files "
                 "WHERE fs_entry_id = $1 ON CONFLICT (file_id) DO UPDATE "
                 "SET last_used_at = GREATEST(file_local_use.last_used_at, EXCLUDED.last_used_at)",
                 pqxx::params{fileId, static_cast<int64_t>(at)});
    });
}

std::unordered_map<uint32_t, std::time_t> LocalSpace::lastUses(const uint32_t vaultId) {
    return Transactions::read("LocalSpace::lastUses", [&](pqxx::transaction_base& txn) {
        std::unordered_map<uint32_t, std::time_t> out;
        for (const auto& r : txn.exec("SELECT u.file_id, EXTRACT(EPOCH FROM u.last_used_at)::bigint FROM file_local_use u "
                                      "JOIN fs_entry e ON e.id = u.file_id WHERE e.vault_id = $1", pqxx::params{vaultId}))
            out.emplace(r[0].as<uint32_t>(), static_cast<std::time_t>(r[1].as<int64_t>()));
        return out;
    });
}

std::optional<uint64_t> LocalSpace::limit(const uint32_t vaultId) {
    return Transactions::read("LocalSpace::limit", [&](pqxx::transaction_base& txn) -> std::optional<uint64_t> {
        const auto res = txn.exec("SELECT local_limit_bytes FROM s3 WHERE vault_id = $1", pqxx::params{vaultId});
        return res.empty() ? std::nullopt : res[0][0].as<std::optional<uint64_t>>();
    });
}

void LocalSpace::setLimit(const uint32_t vaultId, const std::optional<uint64_t> bytes) {
    Transactions::exec("LocalSpace::setLimit", [&](pqxx::work& txn) {
        txn.exec("UPDATE s3 SET local_limit_bytes = $2, local_bytes = NULL, local_measured_at = NULL, local_stays = NULL "
                 "WHERE vault_id = $1", pqxx::params{vaultId, bytes});
    });
}

void LocalSpace::recordMeasured(const uint32_t vaultId, const uint64_t bytes, const std::time_t at,
                                const nlohmann::json& stays) {
    const auto text = stays.is_null() ? std::nullopt : std::make_optional(stays.dump());
    Transactions::exec("LocalSpace::recordMeasured", [&](pqxx::work& txn) {
        txn.exec("UPDATE s3 SET local_bytes = $2, local_measured_at = to_timestamp($3), local_stays = $4::jsonb "
                 "WHERE vault_id = $1", pqxx::params{vaultId, bytes, static_cast<int64_t>(at), text});
    });
}

std::optional<LocalSpace::Measured> LocalSpace::measured(const uint32_t vaultId) {
    return Transactions::read("LocalSpace::measured", [&](pqxx::transaction_base& txn) -> std::optional<Measured> {
        const auto res = txn.exec("SELECT local_bytes, EXTRACT(EPOCH FROM local_measured_at)::bigint, local_stays FROM s3 "
                                  "WHERE vault_id = $1 AND local_bytes IS NOT NULL AND local_measured_at IS NOT NULL",
                                  pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        const auto& r = res[0];
        return Measured{.bytes = r[0].as<uint64_t>(), .at = static_cast<std::time_t>(r[1].as<int64_t>()),
                        .stays = r[2].is_null() ? nlohmann::json(nullptr) : nlohmann::json::parse(r[2].as<std::string>())};
    });
}

std::vector<LocalSpace::Unmet> LocalSpace::unmet() {
    return Transactions::read("LocalSpace::unmet", [&](pqxx::transaction_base& txn) {
        std::vector<Unmet> out;
        for (const auto& r : txn.exec("SELECT s.vault_id, s.local_limit_bytes, s.local_bytes, s.local_stays FROM s3 s "
                                      "JOIN vault v ON v.id = s.vault_id WHERE v.deleted_at IS NULL "
                                      "AND s.local_bytes > s.local_limit_bytes AND s.local_stays IS NOT NULL "
                                      "ORDER BY s.vault_id"))
            out.push_back({.vault_id = r[0].as<uint32_t>(), .limit = r[1].as<uint64_t>(), .bytes = r[2].as<uint64_t>(),
                           .stays = nlohmann::json::parse(r[3].as<std::string>())});
        return out;
    });
}

}
