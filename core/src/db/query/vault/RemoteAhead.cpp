#include "db/query/vault/RemoteAhead.hpp"

#include "db/Transactions.hpp"

#include <pqxx/result>

namespace vh::db::query::vault {

namespace remote_ahead_detail {

const std::string& columns() {
    static const std::string text = [] {
        const auto iso = [](const std::string& column) {
            return "to_char(a." + column + " AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS " + column;
        };
        const auto seconds = [](const std::string& column) {
            return "extract(epoch from a." + column + ")::BIGINT AS " + column;
        };
        return "a.vault_id, a.remote_id, a.seen, a.etag, a.epoch, a.key_version, " + iso("published_at") + ", a.known_epoch, " +
               iso("known_at") + ", " + seconds("found_at") + ", " + seconds("moved_at") + ", " + seconds("accepted_at") +
               ", " + seconds("taken_at") + ", a.accepted_by";
    }();
    return text;
}

template <class T>
std::optional<T> optionalOf(const pqxx::field_ref& f) {
    return f.is_null() ? std::nullopt : std::make_optional(f.as<T>());
}

RemoteAhead::Row rowFrom(const pqxx::row_ref r) {
    RemoteAhead::Row row;
    row.vault_id = r["vault_id"].as<uint32_t>();
    row.remote_id = r["remote_id"].as<uint32_t>();
    row.seen = r["seen"].as<std::string>();
    row.etag = optionalOf<std::string>(r["etag"]);
    row.epoch = optionalOf<uint64_t>(r["epoch"]);
    row.key_version = optionalOf<uint32_t>(r["key_version"]);
    row.published_at = optionalOf<std::string>(r["published_at"]);
    row.known_epoch = optionalOf<uint64_t>(r["known_epoch"]);
    row.known_at = optionalOf<std::string>(r["known_at"]);
    row.found_at = static_cast<std::time_t>(r["found_at"].as<int64_t>());
    if (const auto at = optionalOf<int64_t>(r["moved_at"])) row.moved_at = static_cast<std::time_t>(*at);
    if (const auto at = optionalOf<int64_t>(r["accepted_at"])) row.accepted_at = static_cast<std::time_t>(*at);
    if (const auto at = optionalOf<int64_t>(r["taken_at"])) row.taken_at = static_cast<std::time_t>(*at);
    row.accepted_by = optionalOf<std::string>(r["accepted_by"]);
    return row;
}

std::optional<RemoteAhead::Row> read(pqxx::transaction_base& txn, const RemoteRef remote) {
    const auto res = txn.exec("SELECT " + columns() + " FROM remote_ahead a WHERE a.remote_id = $1", pqxx::params{remote.id});
    return res.empty() ? std::nullopt : std::make_optional(rowFrom(res[0]));
}

}

RemoteAhead::Noted RemoteAhead::note(const RemoteRef remote, const Found& found, const bool own) {
    namespace d = remote_ahead_detail;
    return Transactions::exec("RemoteAhead::note", [&](pqxx::work& txn) {
        const auto epoch = found.epoch ? std::make_optional(static_cast<int64_t>(*found.epoch)) : std::nullopt;
        const auto before = txn.exec("SELECT seen, moved_at IS NOT NULL, taken_at IS NOT NULL FROM remote_ahead "
                                     "WHERE remote_id = $1 FOR UPDATE", pqxx::params{remote.id});
        Noted out;
        if (!before.empty() && before[0][0].as<std::string>() == found.seen) {
            // The same state, which this server may be able to open by now.
            txn.exec("UPDATE remote_ahead SET etag = $2, epoch = $3, key_version = $4, "
                     "  published_at = NULLIF($5, '')::timestamptz WHERE remote_id = $1",
                     pqxx::params{remote.id, found.etag, epoch, found.key_version, found.published_at});
        } else if (!before.empty() && !before[0][2].as<bool>() && !(own && !before[0][1].as<bool>())) {
            // Another state than the waiting one, while this server wrote nothing: somebody else did.
            txn.exec("UPDATE remote_ahead SET seen = $2, etag = $3, epoch = $4, key_version = $5, "
                     "  published_at = NULLIF($6, '')::timestamptz, moved_at = CURRENT_TIMESTAMP, accepted_at = NULL, "
                     "  accepted_by = NULL WHERE remote_id = $1",
                     pqxx::params{remote.id, found.seen, found.etag, epoch, found.key_version, found.published_at});
            out.moved_now = !before[0][1].as<bool>();
        } else {
            txn.exec("DELETE FROM remote_ahead WHERE remote_id = $1", pqxx::params{remote.id});
            txn.exec("INSERT INTO remote_ahead (remote_id, vault_id, seen, etag, epoch, key_version, published_at, known_epoch, "
                     "  known_at) "
                     "SELECT $1, $2, $3, $4, $5, $6, NULLIF($7, '')::timestamptz, s.epoch, h.published_at "
                     "FROM (SELECT 1) one LEFT JOIN remote_manifest_state s ON s.remote_id = $1 AND "
                     "  s.manifest_key = '.vaulthalla/root' "
                     "LEFT JOIN remote_manifest_root h ON h.remote_id = s.remote_id AND h.epoch = s.epoch",
                     pqxx::params{remote.id, remote.vault_id, found.seen, found.etag, epoch, found.key_version,
                                  found.published_at});
            out.first = true;
        }
        out.row = d::read(txn, remote).value();
        return out;
    });
}

std::optional<RemoteAhead::Row> RemoteAhead::get(const RemoteRef remote) {
    return Transactions::read("RemoteAhead::get", [&](pqxx::transaction_base& txn) {
        return remote_ahead_detail::read(txn, remote);
    });
}

std::vector<RemoteAhead::Row> RemoteAhead::waiting() {
    return Transactions::read("RemoteAhead::waiting", [&](pqxx::transaction_base& txn) {
        std::vector<Row> out;
        for (const auto r : txn.exec("SELECT " + remote_ahead_detail::columns() + " FROM remote_ahead a "
                                     "JOIN vault v ON v.id = a.vault_id WHERE v.deleted_at IS NULL AND a.taken_at IS NULL "
                                     "ORDER BY a.vault_id, a.remote_id"))
            out.push_back(remote_ahead_detail::rowFrom(r));
        return out;
    });
}

bool RemoteAhead::accept(const RemoteRef remote, const std::string& seen, const std::string& by) {
    return Transactions::exec("RemoteAhead::accept", [&](pqxx::work& txn) {
        return !txn.exec("UPDATE remote_ahead SET accepted_at = CURRENT_TIMESTAMP, accepted_by = $3 "
                         "WHERE remote_id = $1 AND seen = $2 AND taken_at IS NULL RETURNING remote_id",
                         pqxx::params{remote.id, seen, by}).empty();
    });
}

void RemoteAhead::markTaken(const RemoteRef remote) {
    Transactions::exec("RemoteAhead::markTaken", [&](pqxx::work& txn) {
        txn.exec("UPDATE remote_ahead SET taken_at = CURRENT_TIMESTAMP WHERE remote_id = $1", pqxx::params{remote.id});
    });
}

bool RemoteAhead::settle(const RemoteRef remote) {
    return Transactions::exec("RemoteAhead::settle", [&](pqxx::work& txn) {
        if (!txn.exec("UPDATE remote_ahead a SET taken_at = CURRENT_TIMESTAMP FROM remote_manifest_state s "
                      "WHERE a.remote_id = $1 AND a.taken_at IS NULL AND a.accepted_at IS NOT NULL AND "
                      "  s.remote_id = a.remote_id AND s.manifest_key = '.vaulthalla/root' AND s.root_sha256 = a.seen "
                      "RETURNING a.remote_id", pqxx::params{remote.id}).empty()) return true;
        return !txn.exec("DELETE FROM remote_ahead WHERE remote_id = $1 AND taken_at IS NULL RETURNING remote_id",
                         pqxx::params{remote.id}).empty();
    });
}

bool RemoteAhead::remove(const RemoteRef remote) {
    return Transactions::exec("RemoteAhead::remove", [&](pqxx::work& txn) {
        return !txn.exec("DELETE FROM remote_ahead WHERE remote_id = $1 RETURNING remote_id", pqxx::params{remote.id}).empty();
    });
}

}
