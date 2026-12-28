#include "db/query/sync/OutsideChange.hpp"

#include "db/Rows.hpp"
#include "db/Transactions.hpp"
#include "db/query/mirror/Log.hpp"

#include <fmt/format.h>
#include <pqxx/pqxx>

#include <stdexcept>

namespace vh::db::query::sync {

namespace outside_change_detail {

using O = OutsideChange;
using crypto::id::toUuid;

template <class E>
E fromCode(const std::string& text, const std::initializer_list<E> all) {
    for (const auto e : all)
        if (O::code(e) == text) return e;
    throw std::invalid_argument("unknown outside change code '" + text + "'");
}

std::optional<double> seconds(const std::optional<O::Version>& v) {
    return v && v->at ? std::optional(static_cast<double>(v->at)) : std::nullopt;
}
std::optional<int64_t> bytes(const std::optional<O::Version>& v) {
    return v ? std::optional(static_cast<int64_t>(v->bytes)) : std::nullopt;
}

constexpr std::string_view kWaits = "t.deleted_at IS NULL AND t.emptied_at IS NULL";
// The vault `v` is a live one of this server and has a bucket: only then can somebody decide. A deleted one may come back.
constexpr std::string_view kDecidable =
    "v.type = 's3' AND NOT EXISTS (SELECT 1 FROM mirror_vault m WHERE m.vault_id = v.id AND m.role IN ('mirror', 'orphaned'))";
constexpr std::string_view kEpoch = "extract(epoch FROM {})::bigint";

std::string epoch(const std::string_view column) { return fmt::format(fmt::runtime(kEpoch), column); }

std::string eventsWhere(const std::string_view where) {
    return fmt::format(
        "SELECT e.id, e.vault_id, e.remote_id, COALESCE(r.name, e.remote_name), {}, GREATEST({}, COALESCE(c.last_at, 0)), "
        "  e.vault_files, e.expected, COALESCE(c.files, 0), COALESCE(c.open, 0), COALESCE(k.files, 0), COALESCE(k.bytes, 0), "
        "  {}, {}, {}, e.told, COALESCE(c.let_go, 0) "
        "FROM outside_event e LEFT JOIN vault_remote r ON r.id = e.remote_id "
        "LEFT JOIN LATERAL (SELECT count(*) AS files, count(*) FILTER (WHERE x.decided_at IS NULL) AS open, "
        "    count(*) FILTER (WHERE x.decided_at IS NULL AND x.lost = 'let_go') AS let_go, "
        "    extract(epoch FROM max(x.changed_at))::bigint AS last_at FROM outside_change x WHERE x.event_id = e.id) c ON true "
        "LEFT JOIN LATERAL (SELECT count(DISTINCT x.id) FILTER (WHERE t.id IN (x.mine_kept, x.theirs_kept)) AS files, sum(b.cipher_bytes)::bigint AS bytes FROM outside_change x "
        "    JOIN files_trashed t ON t.outside = x.id AND {} LEFT JOIN recovery_blob b ON b.id = t.blob_id "
        "    WHERE x.event_id = e.id AND x.decided_at IS NULL) k ON true "
        "WHERE {}",
        epoch("e.started_at"), epoch("e.last_at"), epoch("e.ends_at"), epoch("e.ends_since"), epoch("e.held_at"), kWaits, where);
}

O::Event eventOf(const pqxx::row_ref r) {
    return {.id = r[0].as<uint64_t>(), .vault_id = r[1].as<uint32_t>(), .remote_id = r[2].as<std::optional<uint32_t>>(),
            .remote_name = r[3].as<std::string>(), .started_at = r[4].as<std::time_t>(), .last_at = r[5].as<std::time_t>(),
            .vault_files = r[6].as<uint64_t>(), .expected = r[7].as<uint64_t>(), .files = r[8].as<uint64_t>(),
            .open = r[9].as<uint64_t>(), .kept_files = r[10].as<uint64_t>(), .kept_bytes = r[11].as<uint64_t>(),
            .ends_at = r[12].as<std::optional<std::time_t>>(), .ends_since = r[13].as<std::optional<std::time_t>>(),
            .held_at = r[14].as<std::optional<std::time_t>>(), .told = r[15].as<int>(), .let_go = r[16].as<uint64_t>()};
}

std::string changesWhere(const std::string_view where) {
    return fmt::format(
        "SELECT c.id, c.event_id, c.vault_id, c.file_uid::text, c.path, c.what, c.server_won, c.mine_bytes, {}, c.theirs_bytes, {}, "
        "  COALESCE(c.theirs_etag, ''), COALESCE(c.theirs_source, ''), m.id, h.id, c.lost, COALESCE(k.bytes, 0), COALESCE(k.rows, 0) "
        "    - (m.id IS NOT NULL)::int - (h.id IS NOT NULL)::int, {}, c.decision "
        "FROM outside_change c "
        "LEFT JOIN files_trashed m ON m.id = c.mine_kept AND m.deleted_at IS NULL AND m.emptied_at IS NULL "
        "LEFT JOIN files_trashed h ON h.id = c.theirs_kept AND h.deleted_at IS NULL AND h.emptied_at IS NULL "
        "LEFT JOIN LATERAL (SELECT count(*) AS rows, sum(b.cipher_bytes)::bigint AS bytes FROM files_trashed t "
        "    LEFT JOIN recovery_blob b ON b.id = t.blob_id WHERE t.outside = c.id AND {}) k ON true "
        "WHERE {}",
        epoch("c.mine_at"), epoch("c.theirs_at"), epoch("c.changed_at"), kWaits, where);
}

// By the file, wherever it is now; by its path when that file is gone and another came in its place.
constexpr std::string_view kOpenOf =
    "c.vault_id = $1 AND c.decided_at IS NULL AND (c.file_uid = $2::uuid OR (c.path = $3 AND (c.file_uid IS NULL "
    "  OR NOT EXISTS (SELECT 1 FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE f.object_uid = c.file_uid "
    "                 AND e.vault_id = c.vault_id AND e.path <> $3)))) "
    "ORDER BY (c.file_uid = $2::uuid) IS TRUE DESC, c.id DESC LIMIT 1";

std::optional<O::Version> versionOf(const pqxx::row_ref r, const int bytesAt, const int timeAt) {
    if (r[bytesAt].is_null()) return std::nullopt;
    return O::Version{.bytes = r[bytesAt].as<uint64_t>(), .at = r[timeAt].as<std::optional<std::time_t>>().value_or(0)};
}

O::Row rowOf(const pqxx::row_ref r) {
    O::Row out{.id = r[0].as<uint64_t>(), .event_id = r[1].as<uint64_t>(), .vault_id = r[2].as<uint32_t>(),
               .path = r[4].as<std::string>(),
               .what = fromCode(r[5].as<std::string>(), {O::What::Changed, O::What::Deleted, O::What::Both}),
               .server_won = r[6].as<bool>(), .mine = versionOf(r, 7, 8), .theirs = versionOf(r, 9, 10),
               .theirs_etag = r[11].as<std::string>(), .theirs_source = r[12].as<std::string>(),
               .mine_kept = r[13].as<std::optional<uint32_t>>(), .theirs_kept = r[14].as<std::optional<uint32_t>>(),
               .kept_bytes = r[16].as<uint64_t>(), .in_between = r[17].as<uint32_t>(), .changed_at = r[18].as<std::time_t>()};
    if (!r[3].is_null()) out.file_uid = crypto::id::fromUuid(r[3].as<std::string>());
    if (!r[15].is_null()) out.lost = fromCode(r[15].as<std::string>(), {O::Lost::NotHere, O::Lost::NotFetched, O::Lost::LetGo});
    if (!r[19].is_null())
        out.decision = fromCode(r[19].as<std::string>(),
                                {O::Decision::Keep, O::Decision::Mine, O::Decision::Theirs, O::Decision::Time});
    return out;
}

}

std::string_view OutsideChange::code(const What what) {
    switch (what) {
    case What::Changed: return "changed";
    case What::Deleted: return "deleted";
    case What::Both: return "both";
    }
    return "changed";
}

std::string_view OutsideChange::code(const Lost lost) {
    switch (lost) {
    case Lost::NotHere: return "not_here";
    case Lost::NotFetched: return "not_fetched";
    case Lost::LetGo: return "let_go";
    }
    return "not_here";
}

std::string_view OutsideChange::code(const Decision decision) {
    switch (decision) {
    case Decision::Keep: return "keep";
    case Decision::Mine: return "mine";
    case Decision::Theirs: return "theirs";
    case Decision::Time: return "time";
    }
    return "time";
}

uint64_t OutsideChange::eventFor(const ::vh::vault::model::RemoteRef remote, const std::string& remoteName, const uint64_t vaultFiles,
                                 const uint64_t expected) {
    return Transactions::exec("OutsideChange::eventFor", [&](pqxx::work& txn) {
        const auto open = txn.exec(
            "UPDATE outside_event SET last_at = CURRENT_TIMESTAMP, expected = GREATEST(expected, $3) WHERE id = ("
            "  SELECT e.id FROM outside_event e WHERE e.vault_id = $1 AND e.remote_id = $2 AND e.closed_at IS NULL "
            "    AND e.held_at IS NULL AND e.started_at > CURRENT_TIMESTAMP - INTERVAL '1 day' "
            "    AND GREATEST(e.last_at, (SELECT max(c.changed_at) FROM outside_change c WHERE c.event_id = e.id)) "
            "        > CURRENT_TIMESTAMP - INTERVAL '1 hour' "
            "  ORDER BY e.id DESC LIMIT 1) RETURNING id", pqxx::params{remote.vault_id, remote.id, expected});
        if (!open.empty()) return open[0][0].as<uint64_t>();
        return txn.exec("INSERT INTO outside_event (vault_id, remote_id, remote_name, vault_files, expected) "
                        "VALUES ($1, $2, $3, $4, $5) RETURNING id",
                        pqxx::params{remote.vault_id, remote.id, remoteName, vaultFiles, expected}).one_field().as<uint64_t>();
    });
}

uint64_t OutsideChange::record(pqxx::work& txn, const Note& n) {
    using namespace outside_change_detail;
    const auto uid = n.file_uid ? std::optional(toUuid(*n.file_uid)) : std::nullopt;
    const auto open = txn.exec(fmt::format("SELECT c.id, c.what FROM outside_change c WHERE {} FOR UPDATE", kOpenOf),
                               pqxx::params{n.vault_id, uid, n.path});
    const auto lost = n.lost ? std::optional(std::string(code(*n.lost))) : std::nullopt;
    const auto kept = [&](const uint64_t id) {
        if (!n.kept) return id;
        mirror::Log::markMirrorLocal(txn);   // this server's own bookkeeping
        txn.exec("UPDATE files_trashed SET outside = $2 WHERE id = $1", pqxx::params{*n.kept, id});
        mirror::Log::endMirrorLocal(txn);
        return id;
    };
    if (open.empty()) {
        // Somebody may have decided about all of it while the pass still went on.
        txn.exec("UPDATE outside_event SET closed_at = NULL WHERE id = $1 AND closed_at IS NOT NULL", pqxx::params{n.event_id});
        const bool theirs = n.server_won;
        return kept(txn.exec(
            "INSERT INTO outside_change (event_id, vault_id, file_uid, path, what, server_won, mine_bytes, mine_at, theirs_bytes, "
            "  theirs_at, theirs_etag, mine_kept, theirs_kept, lost) VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, "
            "  to_timestamp($8::double precision), $9, to_timestamp($10::double precision), NULLIF($11, ''), $12, $13, $14) RETURNING id",
            pqxx::params{n.event_id, n.vault_id, uid, n.path, std::string(code(n.what)), n.server_won, bytes(n.mine), seconds(n.mine),
                         bytes(n.theirs), seconds(n.theirs), n.theirs_etag, theirs ? std::nullopt : n.kept, theirs ? n.kept : std::nullopt,
                         lost}).one_field().as<uint64_t>());
    }

    const auto id = open[0][0].as<uint64_t>();
    const auto what = n.what == What::Changed && open[0][1].as<std::string>() == code(What::Both) ? What::Both : n.what;
    if (n.server_won) {
        // What the file holds here now is this server's own: whatever was kept before is a version in between.
        txn.exec("UPDATE outside_change SET path = $2, what = $3, server_won = true, mine_bytes = $4, mine_at = to_timestamp($5::double precision), "
                 "  theirs_bytes = $6, theirs_at = to_timestamp($7::double precision), theirs_etag = NULLIF($8, ''), theirs_source = NULL, "
                 "  mine_kept = NULL, theirs_kept = $9, lost = $10, changed_at = CURRENT_TIMESTAMP WHERE id = $1",
                 pqxx::params{id, n.path, std::string(code(what)), bytes(n.mine), seconds(n.mine), bytes(n.theirs), seconds(n.theirs),
                              n.theirs_etag, n.kept, lost});
        return kept(id);
    }
    // What was made here since the bucket's last change is the version to come back to.
    const bool madeHere = n.mine && !n.mine_is_theirs;
    txn.exec("UPDATE outside_change SET path = $2, what = $3, server_won = false, file_uid = COALESCE($4::uuid, file_uid), "
             "  theirs_bytes = $5, theirs_at = to_timestamp($6::double precision), theirs_etag = NULLIF($7, ''), theirs_source = NULL, "
             "  theirs_kept = NULL, changed_at = CURRENT_TIMESTAMP, "
             "  mine_bytes = CASE WHEN $8 THEN $9 ELSE mine_bytes END, "
             "  mine_at = CASE WHEN $8 THEN to_timestamp($10::double precision) ELSE mine_at END, "
             "  mine_kept = CASE WHEN $8 THEN $11 ELSE mine_kept END, lost = CASE WHEN $8 THEN $12 ELSE lost END WHERE id = $1",
             pqxx::params{id, n.path, std::string(code(what)), uid, bytes(n.theirs), seconds(n.theirs), n.theirs_etag, madeHere,
                          bytes(n.mine), seconds(n.mine), n.kept, lost});
    return kept(id);
}

void OutsideChange::notFetched(const uint64_t changeId) {
    Transactions::exec("OutsideChange::notFetched", [&](pqxx::work& txn) {
        txn.exec("UPDATE outside_change SET theirs_kept = NULL, lost = 'not_fetched' WHERE id = $1 AND decided_at IS NULL",
                 pqxx::params{changeId});
    });
}

void OutsideChange::followed(const uint32_t vaultId, const crypto::id::ObjectUid& fileUid, const std::string& source,
                             const uint64_t bytes) {
    Transactions::exec("OutsideChange::followed", [&](pqxx::work& txn) {
        txn.exec("UPDATE outside_change SET theirs_source = $3, theirs_bytes = $4 "
                 "WHERE vault_id = $1 AND file_uid = $2::uuid AND decided_at IS NULL",
                 pqxx::params{vaultId, outside_change_detail::toUuid(fileUid), source, bytes});
    });
}

uint32_t OutsideChange::addTheirs(pqxx::work& txn, const uint32_t fileId, const Version& theirs, const std::string& etag,
                                  const std::string& iv, const unsigned int keyVersion) {
    return txn.exec("INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias, size_bytes, trashed_at, content_of, cause, "
                    "  remote_etag, encryption_iv, encrypted_with_key_version, mime_type, mode, owner_uid, group_gid, created_at, "
                    "  modified_at, created_by) "
                    "SELECT fs.vault_id, fs.path, '', '', $2, NOW(), f.object_uid, 'sync', $4, NULLIF($5, ''), NULLIF($6, 0), f.mime_type, "
                    "  fs.mode, fs.owner_uid, fs.group_gid, fs.created_at, to_timestamp($3::double precision), fs.created_by "
                    "FROM fs_entry fs JOIN files f ON f.fs_entry_id = fs.id WHERE fs.id = $1 RETURNING id",
                    pqxx::params{fileId, theirs.bytes, static_cast<double>(theirs.at), etag, iv, static_cast<int>(keyVersion)})
        .one_field().as<uint32_t>();
}

std::vector<OutsideChange::Event> OutsideChange::openEvents(const std::optional<uint32_t> vaultId) {
    using namespace outside_change_detail;
    return Transactions::read("OutsideChange::openEvents", [&](pqxx::transaction_base& txn) {
        return mapRows(txn.exec(eventsWhere(fmt::format(
                                    "e.closed_at IS NULL AND ($1::int IS NULL OR e.vault_id = $1) "
                                    "  AND EXISTS (SELECT 1 FROM vault v WHERE v.id = e.vault_id AND v.deleted_at IS NULL AND {}) "
                                    "ORDER BY e.started_at, e.id", kDecidable)),
                                pqxx::params{vaultId}), eventOf);
    });
}

std::optional<OutsideChange::Event> OutsideChange::event(const uint64_t id) {
    using namespace outside_change_detail;
    return Transactions::read("OutsideChange::event", [&](pqxx::transaction_base& txn) -> std::optional<Event> {
        const auto res = txn.exec(eventsWhere("e.id = $1"), pqxx::params{id});
        return res.empty() ? std::nullopt : std::optional(eventOf(res[0]));
    });
}

bool OutsideChange::anyOpen() {
    return Transactions::read("OutsideChange::anyOpen", [](pqxx::transaction_base& txn) {
        return txn.exec("SELECT EXISTS (SELECT 1 FROM outside_event WHERE closed_at IS NULL)").one_field().as<bool>();
    });
}

std::vector<std::pair<uint32_t, uint64_t>> OutsideChange::often(const uint64_t atLeast, const int days) {
    return Transactions::read("OutsideChange::often", [&](pqxx::transaction_base& txn) {
        std::vector<std::pair<uint32_t, uint64_t>> out;
        for (const auto& r : txn.exec("SELECT e.vault_id, count(*) FROM outside_event e "
                                      "WHERE e.started_at > CURRENT_TIMESTAMP - make_interval(days => $2) "
                                      "  AND EXISTS (SELECT 1 FROM outside_change c WHERE c.event_id = e.id) "
                                      "GROUP BY e.vault_id HAVING count(*) >= $1 ORDER BY e.vault_id", pqxx::params{atLeast, days}))
            out.emplace_back(r[0].as<uint32_t>(), r[1].as<uint64_t>());
        return out;
    });
}

std::vector<OutsideChange::Row> OutsideChange::openChanges(const uint64_t eventId) {
    using namespace outside_change_detail;
    return Transactions::read("OutsideChange::openChanges", [&](pqxx::transaction_base& txn) {
        return mapRows(txn.exec(changesWhere("c.event_id = $1 AND c.decided_at IS NULL ORDER BY c.path, c.id"), pqxx::params{eventId}), rowOf);
    });
}

std::optional<OutsideChange::Row> OutsideChange::change(const uint64_t id) {
    using namespace outside_change_detail;
    return Transactions::read("OutsideChange::change", [&](pqxx::transaction_base& txn) -> std::optional<Row> {
        const auto res = txn.exec(changesWhere("c.id = $1"), pqxx::params{id});
        return res.empty() ? std::nullopt : std::optional(rowOf(res[0]));
    });
}

std::optional<OutsideChange::Row> OutsideChange::openOf(const uint32_t vaultId,
                                                        const std::optional<crypto::id::ObjectUid>& fileUid, const std::string& path) {
    using namespace outside_change_detail;
    return Transactions::read("OutsideChange::openOf", [&](pqxx::transaction_base& txn) -> std::optional<Row> {
        const auto res = txn.exec(changesWhere(kOpenOf), pqxx::params{vaultId, fileUid ? std::optional(toUuid(*fileUid)) : std::nullopt, path});
        return res.empty() ? std::nullopt : std::optional(rowOf(res[0]));
    });
}

bool OutsideChange::decide(const uint64_t changeId, const Decision decision, const std::optional<uint32_t> by) {
    return Transactions::exec("OutsideChange::decide", [&](pqxx::work& txn) {
        if (txn.exec("UPDATE outside_change SET decided_at = CURRENT_TIMESTAMP, decision = $2, decided_by = $3 "
                     "WHERE id = $1 AND decided_at IS NULL", pqxx::params{changeId, std::string(code(decision)), by}).affected_rows() == 0)
            return false;
        // From now on it waits as everything else in the trash: whoever decided wrongly still finds it there.
        mirror::Log::markMirrorLocal(txn);
        txn.exec(fmt::format("UPDATE files_trashed t SET held_since = CURRENT_TIMESTAMP WHERE t.outside = $1 AND {}",
                             outside_change_detail::kWaits), pqxx::params{changeId});
        return true;
    });
}

void OutsideChange::hold(const uint64_t eventId, const uint32_t by) {
    Transactions::exec("OutsideChange::hold", [&](pqxx::work& txn) {
        txn.exec("UPDATE outside_event SET held_at = CURRENT_TIMESTAMP, held_by = $2, ends_at = NULL, ends_since = NULL "
                 "WHERE id = $1 AND closed_at IS NULL", pqxx::params{eventId, by});
    });
}

void OutsideChange::reconcile() {
    using namespace outside_change_detail;
    Transactions::exec("OutsideChange::reconcile", [](pqxx::work& txn) {
        // Whatever this does to rows of the trash is this server's own bookkeeping, also in a vault it holds for another one.
        mirror::Log::markMirrorLocal(txn);
        // The vault has no bucket any more, or another server is in charge of it now: what was kept waits as everything else
        // that a bucket replaced.
        txn.exec(fmt::format("WITH over AS (UPDATE outside_change c SET decided_at = CURRENT_TIMESTAMP, decision = 'time' FROM vault v "
                             "              WHERE v.id = c.vault_id AND c.decided_at IS NULL AND NOT ({}) RETURNING c.id) "
                             "UPDATE files_trashed t SET held_since = CURRENT_TIMESTAMP FROM over WHERE t.outside = over.id AND {}",
                             kDecidable, kWaits));
        // Somebody used the trash itself.
        txn.exec("UPDATE outside_change c SET decided_at = CURRENT_TIMESTAMP, "
                 "  decision = CASE WHEN t.emptied_at IS NULL THEN CASE WHEN t.id = c.theirs_kept THEN 'theirs' ELSE 'mine' END "
                 "                  WHEN t.emptied_why = 'person' THEN 'keep' ELSE 'time' END "
                 "FROM files_trashed t WHERE c.decided_at IS NULL AND t.id IN (c.mine_kept, c.theirs_kept) "
                 "  AND ((t.emptied_at IS NULL AND t.deleted_at IS NOT NULL) OR t.emptied_why IN ('person', 'time'))");
        // The room was needed, or its content is gone from the disk.
        txn.exec("UPDATE outside_change c SET lost = 'let_go', mine_kept = CASE WHEN t.id = c.mine_kept THEN NULL ELSE c.mine_kept END, "
                 "  theirs_kept = CASE WHEN t.id = c.theirs_kept THEN NULL ELSE c.theirs_kept END "
                 "FROM files_trashed t WHERE c.decided_at IS NULL AND t.id IN (c.mine_kept, c.theirs_kept) "
                 "  AND t.emptied_at IS NOT NULL");
        // It was renamed or moved here.
        txn.exec("UPDATE outside_change c SET path = e.path FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                 "WHERE c.decided_at IS NULL AND f.object_uid = c.file_uid AND e.vault_id = c.vault_id AND e.path <> c.path");
        txn.exec("UPDATE outside_change c SET decided_at = CURRENT_TIMESTAMP, decision = 'time' FROM outside_event e "
                 "WHERE e.id = c.event_id AND c.decided_at IS NULL AND e.ends_at <= CURRENT_TIMESTAMP");
        // Nothing to decide about any more: it was only to be told.
        txn.exec("UPDATE outside_change c SET decided_at = CURRENT_TIMESTAMP, decision = 'time' "
                 "WHERE c.decided_at IS NULL AND c.changed_at < CURRENT_TIMESTAMP - INTERVAL '7 days' "
                 "  AND NOT EXISTS (SELECT 1 FROM outside_change x JOIN files_trashed t ON t.outside = x.id "
                 "      WHERE x.event_id = c.event_id AND x.decided_at IS NULL AND t.deleted_at IS NULL AND t.emptied_at IS NULL)");
        // An event is there a moment before its first change.
        txn.exec("UPDATE outside_event e SET closed_at = CURRENT_TIMESTAMP WHERE e.closed_at IS NULL "
                 "  AND e.last_at < CURRENT_TIMESTAMP - INTERVAL '1 minute' "
                 "  AND NOT EXISTS (SELECT 1 FROM outside_change c WHERE c.event_id = e.id AND c.decided_at IS NULL) "
                 "  AND (e.last_at < CURRENT_TIMESTAMP - INTERVAL '1 day' "
                 "       OR EXISTS (SELECT 1 FROM outside_change c WHERE c.event_id = e.id))");
        txn.exec("DELETE FROM outside_event WHERE closed_at < CURRENT_TIMESTAMP - INTERVAL '90 days'");
    });
}

bool OutsideChange::letInBetweenGo(const uint64_t eventId) {
    return Transactions::exec("OutsideChange::letInBetweenGo", [&](pqxx::work& txn) {
        mirror::Log::markMirrorLocal(txn);
        return txn.exec(fmt::format("UPDATE files_trashed t SET outside = NULL, held_since = CURRENT_TIMESTAMP "
                                    "FROM outside_change c, outside_event e WHERE e.id = $1 AND c.event_id = e.id AND c.decided_at IS NULL "
                                    "  AND t.outside = c.id AND {} AND t.id IS DISTINCT FROM c.mine_kept "
                                    "  AND t.id IS DISTINCT FROM c.theirs_kept AND (e.held_at IS NULL OR t.held_since > e.held_at)",
                                    outside_change_detail::kWaits), pqxx::params{eventId}).affected_rows() > 0;
    });
}

void OutsideChange::setEnd(const uint64_t eventId, const std::optional<std::chrono::seconds> fromNow) {
    Transactions::exec("OutsideChange::setEnd", [&](pqxx::work& txn) {
        const auto s = fromNow ? std::optional(static_cast<double>(fromNow->count())) : std::nullopt;
        // Notices of an event without an end so far say nothing of one: they start again.
        txn.exec("UPDATE outside_event SET ends_at = CURRENT_TIMESTAMP + make_interval(secs => $2), "
                 "  ends_since = CASE WHEN $2::double precision IS NULL THEN NULL ELSE COALESCE(ends_since, CURRENT_TIMESTAMP) END, "
                 "  told = CASE WHEN $2::double precision IS NOT NULL AND ends_at IS NULL THEN 0 ELSE told END "
                 "WHERE id = $1 AND closed_at IS NULL", pqxx::params{eventId, s});
    });
}

void OutsideChange::setTold(const uint64_t eventId, const int told) {
    Transactions::exec("OutsideChange::setTold", [&](pqxx::work& txn) {
        txn.exec("UPDATE outside_event SET told = GREATEST(told, $2) WHERE id = $1", pqxx::params{eventId, told});
    });
}

}
