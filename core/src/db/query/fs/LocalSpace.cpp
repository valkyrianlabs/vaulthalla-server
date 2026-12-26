#include "db/query/fs/LocalSpace.hpp"

#include "db/Transactions.hpp"

namespace vh::db::query::fs {

std::vector<LocalSpace::Pin> LocalSpace::pins(const uint32_t vaultId) {
    return Transactions::read("LocalSpace::pins", [&](pqxx::transaction_base& txn) {
        std::vector<Pin> rows;
        for (const auto& r : txn.exec("SELECT p.entry_id, e.path, p.keep, p.cloud, "
                                      "EXTRACT(EPOCH FROM p.archived_ok_at)::bigint, u.name FROM local_pin p "
                                      "JOIN fs_entry e ON e.id = p.entry_id LEFT JOIN users u ON u.id = p.archived_ok_by "
                                      "WHERE e.vault_id = $1 AND CASE WHEN EXISTS (SELECT 1 FROM sync s JOIN rsync r "
                                      "ON r.sync_id = s.id WHERE s.vault_id = $1 AND r.strategy = 'hybrid') "
                                      "THEN strpos(substr(e.path, 2), '/') = 0 ELSE NOT p.cloud END ORDER BY e.path",
                                      pqxx::params{vaultId})) {
            auto& pin = rows.emplace_back(Pin{.entry_id = r[0].as<uint32_t>(), .path = r[1].as<std::string>()});
            pin.setting = r[2].as<bool>() ? Setting::Keep : r[3].as<bool>() ? Setting::Cloud : Setting::Vault;
            if (!r[4].is_null())
                pin.archived_ok = {.at = static_cast<std::time_t>(r[4].as<int64_t>()),
                                   .by = r[5].is_null() ? std::string{} : r[5].as<std::string>()};
        }
        return rows;
    });
}

bool LocalSpace::setPin(const uint32_t vaultId, const uint32_t entryId, const Setting setting,
                        const std::optional<uint32_t> archivedOkBy) {
    return Transactions::exec("LocalSpace::setPin", [&](pqxx::work& txn) {
        const bool agreed = setting == Setting::Cloud && archivedOkBy;
        return txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
                        "SELECT id, $3, $4, CASE WHEN $5 THEN now() END, $6 FROM fs_entry WHERE id = $1 AND vault_id = $2 "
                        "ON CONFLICT (entry_id) DO UPDATE SET keep = EXCLUDED.keep, cloud = EXCLUDED.cloud, "
                        "archived_ok_at = EXCLUDED.archived_ok_at, archived_ok_by = EXCLUDED.archived_ok_by",
                        pqxx::params{entryId, vaultId, setting == Setting::Keep, setting == Setting::Cloud, agreed,
                                     agreed ? archivedOkBy : std::nullopt})
                   .affected_rows() > 0;
    });
}

void LocalSpace::clearPin(const uint32_t entryId) {
    Transactions::exec("LocalSpace::clearPin", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM local_pin WHERE entry_id = $1", pqxx::params{entryId});
    });
}

void LocalSpace::setDefault(const uint32_t vaultId, const Setting setting, const std::optional<uint32_t> archivedOkBy) {
    Transactions::exec("LocalSpace::setDefault", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
                 "SELECT e.id, NOT COALESCE(d.cloud, FALSE), COALESCE(d.cloud, FALSE), d.archived_ok_at, d.archived_ok_by "
                 "FROM fs_entry e LEFT JOIN (SELECT p.* FROM local_pin p JOIN fs_entry r ON r.id = p.entry_id "
                 "WHERE r.vault_id = $1 AND r.path = '/') d ON TRUE "
                 "WHERE e.vault_id = $1 AND e.path <> '/' AND strpos(substr(e.path, 2), '/') = 0 "
                 "ON CONFLICT (entry_id) DO NOTHING", pqxx::params{vaultId});
        const bool cloud = setting == Setting::Cloud;
        txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
                 "SELECT id, $2, $3, CASE WHEN $4 THEN now() END, $5 FROM fs_entry WHERE vault_id = $1 AND path = '/' "
                 "ON CONFLICT (entry_id) DO UPDATE SET keep = EXCLUDED.keep, cloud = EXCLUDED.cloud, "
                 "archived_ok_at = EXCLUDED.archived_ok_at, archived_ok_by = EXCLUDED.archived_ok_by",
                 pqxx::params{vaultId, !cloud, cloud, cloud && archivedOkBy, cloud ? archivedOkBy : std::nullopt});
    });
}

std::optional<LocalSpace::Moving> LocalSpace::beforeMove(pqxx::work& txn, const uint32_t vaultId, const uint32_t entryId) {
    const auto r = txn.exec(
        "SELECT strpos(substr(e.path, 2), '/') = 0, p.keep, p.cloud, EXTRACT(EPOCH FROM p.archived_ok_at)::bigint, "
        "p.archived_ok_by FROM fs_entry e JOIN sync s ON s.vault_id = e.vault_id JOIN rsync r ON r.sync_id = s.id "
        "AND r.strategy = 'hybrid' LEFT JOIN LATERAL (SELECT q.* FROM local_pin q JOIN fs_entry t ON t.id = q.entry_id "
        "WHERE t.vault_id = e.vault_id AND t.path IN ('/', '/' || split_part(e.path, '/', 2)) "
        "ORDER BY length(t.path) DESC LIMIT 1) p ON TRUE WHERE e.id = $1 AND e.vault_id = $2",
        pqxx::params{entryId, vaultId});
    if (r.empty()) return std::nullopt;
    const auto& row = r[0];
    Moving out{.top = row[0].as<bool>(), .setting = Setting::Keep};
    if (!row[2].is_null() && row[2].as<bool>()) {
        out.setting = Setting::Cloud;
        out.archived_ok_at = row[3].as<std::optional<int64_t>>();
        out.archived_ok_by = row[4].as<std::optional<uint32_t>>();
    }
    return out;
}

void LocalSpace::afterMove(pqxx::work& txn, const uint32_t entryId, const Moving& was, const bool replaced) {
    const auto r = txn.exec("SELECT strpos(substr(path, 2), '/') = 0 FROM fs_entry WHERE id = $1", pqxx::params{entryId});
    if (r.empty()) return;
    if (!r[0][0].as<bool>()) {
        if (was.top) txn.exec("DELETE FROM local_pin WHERE entry_id = $1", pqxx::params{entryId});
        return;
    }
    if (was.top || replaced) return;   // it has its setting with it, or goes by the default as before
    const bool cloud = was.setting == Setting::Cloud;
    txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
             "VALUES ($1, $2, $3, to_timestamp($4), $5) ON CONFLICT (entry_id) DO NOTHING",
             pqxx::params{entryId, !cloud, cloud, was.archived_ok_at, was.archived_ok_by});
}

void LocalSpace::becomeHybrid(pqxx::work& txn, const uint32_t vaultId, const std::vector<uint32_t>& inCloud,
                              const std::optional<uint32_t> archivedOkBy) {
    txn.exec("DELETE FROM local_pin p USING fs_entry e WHERE e.id = p.entry_id AND e.vault_id = $1", pqxx::params{vaultId});
    for (const auto id : inCloud)
        txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
                 "SELECT id, FALSE, TRUE, CASE WHEN $3 THEN now() END, $4 FROM fs_entry WHERE id = $1 AND vault_id = $2 "
                 "AND path <> '/' AND strpos(substr(path, 2), '/') = 0",
                 pqxx::params{id, vaultId, archivedOkBy.has_value(), archivedOkBy});
    txn.exec("UPDATE s3 SET local_limit_bytes = NULL, local_bytes = NULL, local_measured_at = NULL, local_stays = NULL "
             "WHERE vault_id = $1", pqxx::params{vaultId});
}

void LocalSpace::leaveHybrid(pqxx::work& txn, const uint32_t vaultId, const bool kept) {
    if (kept)
        // What went by the default, on disk or in the cloud, first gets it as its own.
        txn.exec("INSERT INTO local_pin (entry_id, keep) SELECT e.id, TRUE FROM fs_entry e "
                 "WHERE e.vault_id = $1 AND e.path <> '/' AND strpos(substr(e.path, 2), '/') = 0 AND NOT EXISTS "
                 "(SELECT 1 FROM local_pin p JOIN fs_entry r ON r.id = p.entry_id WHERE r.vault_id = $1 AND r.path = '/' "
                 "AND p.cloud) ON CONFLICT (entry_id) DO NOTHING", pqxx::params{vaultId});
    txn.exec("DELETE FROM local_pin p USING fs_entry e WHERE e.id = p.entry_id AND e.vault_id = $1 "
             "AND (NOT $2 OR p.cloud OR e.path = '/' OR strpos(substr(e.path, 2), '/') > 0)", pqxx::params{vaultId, kept});
}

std::vector<uint32_t> LocalSpace::vaultsWithCloud() {
    return Transactions::read("LocalSpace::vaultsWithCloud", [&](pqxx::transaction_base& txn) {
        std::vector<uint32_t> out;
        for (const auto& r : txn.exec("SELECT DISTINCT e.vault_id FROM local_pin p JOIN fs_entry e ON e.id = p.entry_id "
                                      "JOIN vault v ON v.id = e.vault_id JOIN sync s ON s.vault_id = v.id "
                                      "JOIN rsync r ON r.sync_id = s.id WHERE p.cloud AND r.strategy = 'hybrid' "
                                      "AND v.deleted_at IS NULL "
                                      "ORDER BY e.vault_id"))
            out.push_back(r[0].as<uint32_t>());
        return out;
    });
}

void LocalSpace::dropCloud(pqxx::work& txn, const uint32_t vaultId) {
    txn.exec("DELETE FROM local_pin p USING fs_entry e WHERE e.id = p.entry_id AND e.vault_id = $1 AND p.cloud",
             pqxx::params{vaultId});
    txn.exec("DELETE FROM file_lost l USING fs_entry e WHERE e.id = l.file_id AND e.vault_id = $1", pqxx::params{vaultId});
}

void LocalSpace::passPin(pqxx::work& txn, const uint32_t fromEntry, const uint32_t toEntry) {
    txn.exec("INSERT INTO local_pin (entry_id, keep, cloud, archived_ok_at, archived_ok_by) "
             "SELECT $2, keep, cloud, archived_ok_at, archived_ok_by FROM local_pin WHERE entry_id = $1 "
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

void LocalSpace::noteFetched(const uint32_t fileId, const std::time_t at) {
    Transactions::exec("LocalSpace::noteFetched", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO file_local_use (file_id, last_used_at, fetched_at) SELECT fs_entry_id, to_timestamp($2), "
                 "to_timestamp($2) FROM files WHERE fs_entry_id = $1 ON CONFLICT (file_id) DO UPDATE "
                 "SET last_used_at = GREATEST(file_local_use.last_used_at, EXCLUDED.last_used_at), "
                 "fetched_at = EXCLUDED.fetched_at",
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

std::optional<LocalSpace::Use> LocalSpace::useOf(const uint32_t fileId) {
    return Transactions::read("LocalSpace::useOf", [&](pqxx::transaction_base& txn) -> std::optional<Use> {
        const auto res = txn.exec("SELECT EXTRACT(EPOCH FROM last_used_at)::bigint, EXTRACT(EPOCH FROM fetched_at)::bigint "
                                  "FROM file_local_use WHERE file_id = $1", pqxx::params{fileId});
        if (res.empty()) return std::nullopt;
        return Use{.last = static_cast<std::time_t>(res[0][0].as<int64_t>()), .fetched = res[0][1].as<std::optional<int64_t>>()};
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

void LocalSpace::recordLost(const uint32_t vaultId, const std::unordered_map<uint32_t, Lost>& files, const bool whole) {
    if (files.empty() && !whole) return;
    auto rows = nlohmann::json::array();
    for (const auto& [id, what] : files) rows.push_back({{"id", id}, {"what", what == Lost::Missing ? "missing" : "changed"}});
    const auto text = rows.dump();
    Transactions::exec("LocalSpace::recordLost", [&](pqxx::work& txn) {
        if (whole)
            txn.exec("DELETE FROM file_lost l USING fs_entry e WHERE e.id = l.file_id AND e.vault_id = $1 AND NOT EXISTS "
                     "(SELECT 1 FROM jsonb_to_recordset($2::jsonb) AS f(id INTEGER) WHERE f.id = l.file_id)",
                     pqxx::params{vaultId, text});
        if (files.empty()) return;
        txn.exec("INSERT INTO file_lost (file_id, what) SELECT f.id, f.what FROM jsonb_to_recordset($2::jsonb) "
                 "AS f(id INTEGER, what TEXT) JOIN files x ON x.fs_entry_id = f.id JOIN fs_entry e ON e.id = f.id "
                 "WHERE e.vault_id = $1 ON CONFLICT (file_id) DO UPDATE SET what = EXCLUDED.what",
                 pqxx::params{vaultId, text});
    });
}

std::vector<LocalSpace::LostFile> LocalSpace::lost(const std::optional<uint32_t> vaultId) {
    return Transactions::read("LocalSpace::lost", [&](pqxx::transaction_base& txn) {
        std::vector<LostFile> out;
        for (const auto& r : txn.exec("SELECT e.vault_id, l.file_id, e.path, f.size_bytes, l.what, "
                                      "EXTRACT(EPOCH FROM l.since)::bigint FROM file_lost l "
                                      "JOIN fs_entry e ON e.id = l.file_id JOIN files f ON f.fs_entry_id = l.file_id "
                                      "JOIN vault v ON v.id = e.vault_id WHERE v.deleted_at IS NULL "
                                      "AND ($1::integer IS NULL OR e.vault_id = $1) ORDER BY e.vault_id, e.path",
                                      pqxx::params{vaultId}))
            out.push_back({.vault_id = r[0].as<uint32_t>(), .file_id = r[1].as<uint32_t>(), .path = r[2].as<std::string>(),
                           .size_bytes = r[3].as<uint64_t>(),
                           .what = r[4].as<std::string>() == "changed" ? Lost::Changed : Lost::Missing,
                           .since = static_cast<std::time_t>(r[5].as<int64_t>())});
        return out;
    });
}

}
