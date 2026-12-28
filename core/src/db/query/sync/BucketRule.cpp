#include "db/query/sync/BucketRule.hpp"

#include "db/Transactions.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

namespace vh::db::query::sync {

namespace {

std::optional<std::time_t> bucketRuleTime(const pqxx::field_ref f) {
    return f.is_null() ? std::nullopt : std::make_optional(static_cast<std::time_t>(f.as<int64_t>()));
}

std::vector<BucketRule::Finding> bucketRuleFindings(const char* name, const std::string& sql) {
    return Transactions::exec(name, [&](pqxx::work& txn) {
        std::vector<BucketRule::Finding> out;
        for (const auto& r : txn.exec(sql))
            out.push_back({.vault_id = r[0].as<uint32_t>(), .files = r[1].as<uint64_t>(), .bytes = r[2].as<uint64_t>()});
        return out;
    });
}

std::vector<uint32_t> bucketRuleVaults(const char* name, const std::string& sql) {
    return Transactions::exec(name, [&](pqxx::work& txn) {
        std::vector<uint32_t> out;
        for (const auto& r : txn.exec(sql)) out.push_back(r[0].as<uint32_t>());
        return out;
    });
}

}

void BucketRule::sending(const RemoteRef remote, const std::string& key, const std::string& contentHash, const std::string& etag) {
    Transactions::exec("BucketRule::sending", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO sync_sent (remote_id, object_key, content_hash, etag) VALUES ($1, $2, $3, NULLIF($4, '')) "
                 "ON CONFLICT (remote_id, object_key, content_hash) DO UPDATE SET started_at = CURRENT_TIMESTAMP, "
                 "etag = COALESCE(EXCLUDED.etag, sync_sent.etag)",
                 pqxx::params{remote.id, key, contentHash, etag});
    });
}

void BucketRule::knowEtag(const RemoteRef remote, const std::string& key, const std::string& contentHash, const std::string& etag) {
    Transactions::exec("BucketRule::knowEtag", [&](pqxx::work& txn) {
        txn.exec("UPDATE sync_sent SET etag = $4 WHERE remote_id = $1 AND object_key = $2 AND content_hash = $3",
                 pqxx::params{remote.id, key, contentHash, etag});
    });
}

std::unordered_map<std::string, std::vector<BucketRule::Sent>> BucketRule::sent(const RemoteRef remote) {
    return Transactions::exec("BucketRule::sent", [&](pqxx::work& txn) {
        std::unordered_map<std::string, std::vector<Sent>> out;
        for (const auto& r : txn.exec("SELECT object_key, content_hash, COALESCE(etag, '') FROM sync_sent WHERE remote_id = $1",
                                      pqxx::params{remote.id}))
            out[r[0].as<std::string>()].push_back({.content_hash = r[1].as<std::string>(), .etag = r[2].as<std::string>()});
        return out;
    });
}

void BucketRule::published(const RemoteRef remote, const std::vector<std::pair<std::string, std::string>>& etags,
                           const std::vector<std::string>& gone) {
    if (etags.empty() && gone.empty()) return;
    auto rows = nlohmann::json::array();
    for (const auto& [key, etag] : etags) rows.push_back({{"k", key}, {"h", kPublished}, {"e", etag}});
    for (const auto& key : gone) rows.push_back({{"k", key}, {"h", kRemoved}, {"e", nullptr}});
    Transactions::exec("BucketRule::published", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO sync_sent (remote_id, object_key, content_hash, etag) "
                 "SELECT $1::int, x->>'k', x->>'h', x->>'e' FROM jsonb_array_elements($2::jsonb) x "
                 "ON CONFLICT (remote_id, object_key, content_hash) DO UPDATE SET etag = EXCLUDED.etag, "
                 "started_at = CURRENT_TIMESTAMP",
                 pqxx::params{remote.id, rows.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)});
    });
}

std::unordered_map<std::string, std::string> BucketRule::left(const RemoteRef remote) {
    return Transactions::exec("BucketRule::left", [&](pqxx::work& txn) {
        std::unordered_map<std::string, std::string> out;
        for (const auto& r : txn.exec("SELECT object_key, COALESCE(etag, '') FROM sync_left WHERE remote_id = $1",
                                      pqxx::params{remote.id}))
            out.emplace(r[0].as<std::string>(), r[1].as<std::string>());
        return out;
    });
}

void BucketRule::forgetOld(const RemoteRef remote) {
    Transactions::exec("BucketRule::forgetOld", [&](pqxx::work& txn) {
        const pqxx::params old{remote.id, kRememberSentDays};
        txn.exec("DELETE FROM sync_sent WHERE remote_id = $1 AND started_at < CURRENT_TIMESTAMP - make_interval(days => $2)", old);
        // One whose object the index still has goes with it, however long that takes.
        txn.exec("DELETE FROM sync_left l WHERE remote_id = $1 AND since < CURRENT_TIMESTAMP - make_interval(days => $2) "
                 "AND NOT EXISTS (SELECT 1 FROM remote_object_index i WHERE i.remote_id = l.remote_id "
                 "AND i.object_key = ltrim(l.object_key, '/'))", old);
    });
}

std::string_view BucketRule::code(const Why why) {
    switch (why) {
    case Why::Archived: return "archived";
    case Why::NoSpace: return "no_space";
    case Why::Budget: return "budget";
    case Why::Name: return "name";
    }
    return "name";
}

void BucketRule::setNotTaken(const RemoteRef remote, const std::vector<Left>& all, const bool listed) {
    auto rows = nlohmann::json::array();
    for (const auto& l : all) rows.push_back({{"k", l.key}, {"r", code(l.why)}, {"b", l.bytes}});
    Transactions::exec("BucketRule::setNotTaken", [&](pqxx::work& txn) {
        // A key that isn't text can't be a file's name either; it is shown with a mark in place of what isn't.
        const pqxx::params params{remote.id, rows.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace)};
        txn.exec(std::string("DELETE FROM sync_not_taken WHERE remote_id = $1 AND object_key NOT IN "
                             "(SELECT x->>'k' FROM jsonb_array_elements($2::jsonb) x)") + (listed ? "" : " AND reason <> 'name'"),
                 params);
        txn.exec("INSERT INTO sync_not_taken (remote_id, object_key, reason, size_bytes) "
                 "SELECT DISTINCT ON (x->>'k') $1::int, x->>'k', x->>'r', (x->>'b')::bigint FROM jsonb_array_elements($2::jsonb) x "
                 "ON CONFLICT (remote_id, object_key) DO UPDATE SET reason = EXCLUDED.reason, size_bytes = EXCLUDED.size_bytes",
                 params);
    });
}

BucketRule::NotTakenPage BucketRule::notTaken(const RemoteRef remote, const uint64_t limit, const uint64_t offset) {
    return Transactions::exec("BucketRule::notTaken", [&](pqxx::work& txn) {
        NotTakenPage out;
        const auto sum = txn.exec("SELECT count(*), COALESCE(sum(size_bytes), 0)::bigint FROM sync_not_taken WHERE remote_id = $1",
                                  pqxx::params{remote.id}).one_row();
        out.total = sum[0].as<uint64_t>();
        out.bytes = sum[1].as<uint64_t>();
        for (const auto& r : txn.exec("SELECT object_key, reason, size_bytes, EXTRACT(EPOCH FROM since)::bigint FROM sync_not_taken "
                                      "WHERE remote_id = $1 ORDER BY since, object_key LIMIT $2 OFFSET $3",
                                      pqxx::params{remote.id, static_cast<int64_t>(limit), static_cast<int64_t>(offset)}))
            out.first.push_back({.key = r[0].as<std::string>(), .why = r[1].as<std::string>(), .bytes = r[2].as<uint64_t>(),
                                 .since = static_cast<std::time_t>(r[3].as<int64_t>())});
        return out;
    });
}

BucketRule::Bucket BucketRule::bucket(const RemoteRef remote) {
    return Transactions::exec("BucketRule::bucket", [&](pqxx::work& txn) {
        Bucket out;
        const auto res = txn.exec("SELECT EXTRACT(EPOCH FROM listed_at)::bigint, EXTRACT(EPOCH FROM stopped_at)::bigint, "
                                  "unsent_files, unsent_bytes, EXTRACT(EPOCH FROM unsent_at)::bigint, "
                                  "(SELECT EXTRACT(EPOCH FROM max(m.joined_at))::bigint FROM remote_manifest_state m "
                                  " WHERE m.remote_id = r.id AND m.joined_at > CURRENT_TIMESTAMP - INTERVAL '7 days') "
                                  "FROM vault_remote r WHERE id = $1",
                                  pqxx::params{remote.id});
        if (res.empty()) return out;
        const auto r = res[0];
        out.listed_at = bucketRuleTime(r[0]);
        out.stopped_at = bucketRuleTime(r[1]);
        out.joined_at = bucketRuleTime(r[5]);
        if (const auto at = bucketRuleTime(r[4]))
            out.unsent = Bucket::Unsent{.files = r[2].as<uint64_t>(0), .bytes = r[3].as<uint64_t>(0), .at = *at};
        return out;
    });
}

void BucketRule::listed(const RemoteRef remote) {
    Transactions::exec("BucketRule::listed", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault_remote SET listed_at = CURRENT_TIMESTAMP WHERE id = $1", pqxx::params{remote.id});
    });
}

bool BucketRule::stop(const RemoteRef remote) {
    return Transactions::exec("BucketRule::stop", [&](pqxx::work& txn) {
        return txn.exec("UPDATE vault_remote SET stopped_at = CURRENT_TIMESTAMP WHERE id = $1 AND stopped_at IS NULL",
                        pqxx::params{remote.id}).affected_rows() > 0;
    });
}

bool BucketRule::startOver(const RemoteRef remote) {
    return Transactions::exec("BucketRule::startOver", [&](pqxx::work& txn) {
        const pqxx::params id{remote.id};
        if (txn.exec("UPDATE vault_remote SET stopped_at = NULL, listed_at = NULL WHERE id = $1 AND stopped_at IS NOT NULL", id)
                .affected_rows() == 0)
            return false;
        const bool encrypted = txn.exec("UPDATE remote_manifest_state SET etag = NULL WHERE remote_id = $1 AND root_sha256 "
                                        "IS NOT NULL", id).affected_rows() > 0;
        for (const auto* table : {"remote_object_index", "sync_sent", "sync_left", "sync_not_taken"})
            txn.exec(std::string("DELETE FROM ") + table + " WHERE remote_id = $1", id);
        if (!encrypted)
            for (const auto* table : {"sync_file_baseline", "remote_manifest_state"})
                txn.exec(std::string("DELETE FROM ") + table + " WHERE remote_id = $1", id);
        return true;
    });
}

void BucketRule::tellUnsent(const RemoteRef remote, const uint64_t files, const uint64_t bytes) {
    Transactions::exec("BucketRule::tellUnsent", [&](pqxx::work& txn) {
        txn.exec("UPDATE rsync r SET tell_unsent = FALSE FROM sync s WHERE s.id = r.sync_id AND s.vault_id = $1",
                 pqxx::params{remote.vault_id});
        if (files)
            txn.exec("UPDATE vault_remote SET unsent_files = $2, unsent_bytes = $3, unsent_at = CURRENT_TIMESTAMP WHERE id = $1",
                     pqxx::params{remote.id, static_cast<int64_t>(files), static_cast<int64_t>(bytes)});
    });
}

BucketRule::Files BucketRule::filesOf(const uint32_t vaultId) {
    return Transactions::exec("BucketRule::filesOf", [&](pqxx::work& txn) {
        const auto r = txn.exec("SELECT count(*), COALESCE(sum(f.size_bytes), 0)::bigint FROM files f JOIN fs_entry e "
                                "ON e.id = f.fs_entry_id WHERE e.vault_id = $1", pqxx::params{vaultId}).one_row();
        return Files{.files = r[0].as<uint64_t>(), .bytes = r[1].as<uint64_t>()};
    });
}

std::vector<uint32_t> BucketRule::stoppedVaults() {
    return bucketRuleVaults("BucketRule::stoppedVaults",
        "SELECT DISTINCT r.vault_id FROM vault_remote r JOIN vault v ON v.id = r.vault_id "
        "WHERE r.stopped_at IS NOT NULL AND v.deleted_at IS NULL ORDER BY 1");
}

std::vector<uint32_t> BucketRule::joinedVaults() {
    return bucketRuleVaults("BucketRule::joinedVaults",
        "SELECT DISTINCT m.vault_id FROM remote_manifest_state m JOIN vault v ON v.id = m.vault_id "
        "WHERE m.joined_at > CURRENT_TIMESTAMP - INTERVAL '7 days' AND v.deleted_at IS NULL ORDER BY 1");
}

std::vector<BucketRule::Finding> BucketRule::toldUnsent() {
    return bucketRuleFindings("BucketRule::toldUnsent",
        "SELECT r.vault_id, sum(r.unsent_files)::bigint, sum(r.unsent_bytes)::bigint FROM vault_remote r "
        "JOIN vault v ON v.id = r.vault_id WHERE r.unsent_at > CURRENT_TIMESTAMP - INTERVAL '7 days' AND v.deleted_at IS NULL "
        "GROUP BY 1 ORDER BY 1");
}

std::vector<BucketRule::Finding> BucketRule::held() {
    return bucketRuleFindings("BucketRule::held",
        "SELECT vault_id, bucket_held, 0 FROM (SELECT DISTINCT ON (e.vault_id) e.vault_id, e.bucket_held FROM sync_event e "
        "JOIN vault v ON v.id = e.vault_id JOIN sync s ON s.vault_id = v.id "
        "WHERE v.deleted_at IS NULL AND s.enabled AND e.status IN ('success', 'stalled') "
        "ORDER BY e.vault_id, e.timestamp_begin DESC) last WHERE bucket_held > 0 ORDER BY vault_id");
}

}
