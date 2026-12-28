#include "db/query/fs/Trash.hpp"

#include "crypto/id/ObjectUid.hpp"
#include "db/Rows.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/ContentFacts.hpp"
#include "db/query/fs/Directory.hpp"
#include "db/query/mirror/Log.hpp"
#include "db/query/sync/OutsideChange.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "trash/Hold.hpp"

#include <fmt/format.h>
#include <fmt/ranges.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

namespace vh::db::query::fs {

namespace trash_detail {

using vh::fs::model::file::Trashed;

constexpr std::string_view kWaits = "t.deleted_at IS NULL AND t.emptied_at IS NULL";

// Kept until somebody decides about it (sync/Outside.hpp): no time ends it and no limit counts it.
constexpr auto kUndecided = sync::OutsideChange::kUndecided;

// What was kept for such a decision, once that was made. It is worth less than what somebody deleted, and goes before it.
const std::string kDecided = fmt::format("(t.outside IS NOT NULL AND NOT {})", kUndecided);

// What sync took away or replaced here, within its own window (trash::kSyncWindow). Not of a linked server's vault, whose log
// says what ends, and not what somebody decided about.
const std::string kInSyncWindow = fmt::format(
    "((t.cause IS NOT DISTINCT FROM 'sync' OR t.elsewhere) AND NOT EXISTS (SELECT 1 FROM outside_change d WHERE d.id = t.outside AND d.decision IN ('keep', 'mine', 'theirs')) "
    "AND t.held_since > CURRENT_TIMESTAMP - make_interval(secs => {}) AND NOT EXISTS (SELECT 1 FROM mirror_vault m "
    "  WHERE m.vault_id = t.vault_id AND m.role IN ('mirror', 'orphaned')))", vh::trash::kSyncWindow.count());

std::string idArray(const std::vector<uint32_t>& ids) { return fmt::format("{{{}}}", fmt::join(ids, ",")); }

// Content that only the trash keeps on this server.
constexpr std::string_view kNothingElseKeeps =
    "NOT EXISTS (SELECT 1 FROM file_versions v WHERE v.blob_id = b.id)";

std::unordered_set<uint32_t> idsWhere(const uint32_t vaultId, const std::string_view condition) {
    return Transactions::read("Trash::idsWhere", [&](pqxx::transaction_base& txn) {
        std::unordered_set<uint32_t> out;
        for (const auto& r : txn.exec(fmt::format("SELECT t.id FROM files_trashed t WHERE t.vault_id = $1 AND {} AND {}", kWaits, condition),
                                      pqxx::params{vaultId}))
            out.insert(r[0].as<uint32_t>());
        return out;
    });
}

}

std::vector<Trash::Row> Trash::waiting(const uint32_t vaultId) {
    return Transactions::read("Trash::waiting", [&](pqxx::transaction_base& txn) {
        return sharedRows<trash_detail::Trashed>(txn.exec(fmt::format("SELECT t.* FROM files_trashed t WHERE t.vault_id = $1 AND {} "
                                                        "ORDER BY t.id DESC", trash_detail::kWaits),
                                            pqxx::params{vaultId}));
    });
}

std::vector<Trash::Row> Trash::waitingAt(const uint32_t vaultId, const std::string& path) {
    return Transactions::read("Trash::waitingAt", [&](pqxx::transaction_base& txn) {
        return sharedRows<trash_detail::Trashed>(txn.exec(fmt::format("SELECT t.* FROM files_trashed t WHERE t.vault_id = $1 AND t.path = $2 "
                                                        "AND {} ORDER BY t.held_since DESC, t.id DESC", trash_detail::kWaits),
                                            pqxx::params{vaultId, path}));
    });
}

std::vector<Trash::Row> Trash::unfinishedAt(const uint32_t vaultId, const std::string& path) {
    return Transactions::read("Trash::unfinishedAt", [&](pqxx::transaction_base& txn) {
        return sharedRows<trash_detail::Trashed>(txn.exec("SELECT t.* FROM files_trashed t WHERE t.vault_id = $1 AND t.path = $2 "
                                            "AND t.deleted_at IS NULL AND t.content_of IS NULL ORDER BY t.id DESC",
                                            pqxx::params{vaultId, path}));
    });
}

std::vector<Trash::Row> Trash::emptied(const uint32_t vaultId) {
    return Transactions::read("Trash::emptied", [&](pqxx::transaction_base& txn) {
        return sharedRows<trash_detail::Trashed>(txn.exec("SELECT t.* FROM files_trashed t WHERE t.vault_id = $1 AND t.deleted_at IS NULL "
                                            "AND t.emptied_at IS NOT NULL ORDER BY t.id", pqxx::params{vaultId}));
    });
}

Trash::Row Trash::get(const uint32_t id) {
    return Transactions::read("Trash::get", [&](pqxx::transaction_base& txn) -> Row {
        const auto res = txn.exec("SELECT * FROM files_trashed WHERE id = $1", pqxx::params{id});
        return res.empty() ? nullptr : std::make_shared<trash_detail::Trashed>(res[0]);
    });
}

std::string_view Trash::code(const Why why) {
    switch (why) {
    case Why::Time: return "time";
    case Why::Person: return "person";
    case Why::Room: return "room";
    case Why::Disk: return "disk";
    case Why::Size: return "size";
    case Why::Missing: return "missing";
    case Why::Superseded: return "superseded";
    }
    return "time";
}

uint64_t Trash::endDue(const uint32_t vaultId, const int64_t keepSeconds) {
    return Transactions::exec("Trash::endDue", [&](pqxx::work& txn) {
        return static_cast<uint64_t>(
            txn.exec(fmt::format("UPDATE files_trashed t SET emptied_at = CURRENT_TIMESTAMP, emptied_why = 'time' "
                                 "WHERE t.vault_id = $1 AND {} AND t.held_since <= CURRENT_TIMESTAMP - make_interval(secs => $2) "
                                 "  AND NOT {} AND NOT {}", trash_detail::kWaits, trash_detail::kInSyncWindow, trash_detail::kUndecided),
                     pqxx::params{vaultId, static_cast<double>(keepSeconds)})
                .affected_rows());
    });
}

uint64_t Trash::endWithoutContent(const uint32_t vaultId) {
    return Transactions::exec("Trash::endWithoutContent", [&](pqxx::work& txn) {
        return static_cast<uint64_t>(
            txn.exec(fmt::format("UPDATE files_trashed t SET emptied_at = CURRENT_TIMESTAMP, emptied_why = 'missing' "
                                 "WHERE t.vault_id = $1 AND {} AND t.blob_id IS NULL AND t.size_bytes > 0 "
                                 "AND NOT EXISTS (SELECT 1 FROM vault_remote r WHERE r.vault_id = t.vault_id)", trash_detail::kWaits),
                     pqxx::params{vaultId}).affected_rows());
    });
}

std::vector<uint32_t> Trash::thin(pqxx::work& txn, const uint32_t vaultId, const std::string& path) {
    return mapRows(txn.exec(pqxx::prepped{"thin_trashed_saves"}, pqxx::params{vaultId, path}),
                   [](const pqxx::row_ref r) { return r[0].as<uint32_t>(); });
}

void Trash::restartWait(const uint32_t vaultId) {
    Transactions::exec("Trash::restartWait", [&](pqxx::work& txn) {
        mirror::Log::markMirrorLocal(txn);   // this server's own clock
        txn.exec(fmt::format("UPDATE files_trashed t SET held_since = CURRENT_TIMESTAMP WHERE t.vault_id = $1 AND {}", trash_detail::kWaits),
                 pqxx::params{vaultId});
    });
}

void Trash::takeCharge(pqxx::work& txn, const uint32_t vaultId) {
    const auto held = txn.exec("SELECT (vault_state #>> '{recovery,trash_keep_seconds}')::bigint, "
                               "  (vault_state #>> '{recovery,trash_max_bytes}')::bigint FROM mirror_vault "
                               "WHERE vault_id = $1 AND role IN ('mirror', 'orphaned')", pqxx::params{vaultId});
    if (held.empty()) return;
    const auto seconds = held[0][0].as<std::optional<int64_t>>(), bytes = held[0][1].as<std::optional<int64_t>>();
    if (seconds || bytes)
        txn.exec("INSERT INTO vault_recovery_policy (vault_id, trash_keep_seconds, trash_max_bytes) VALUES ($1, $2, $3) "
                 "ON CONFLICT (vault_id) DO UPDATE SET trash_keep_seconds = EXCLUDED.trash_keep_seconds, "
                 "  trash_max_bytes = EXCLUDED.trash_max_bytes, updated_at = CURRENT_TIMESTAMP",
                 pqxx::params{vaultId, seconds, bytes});
    else
        txn.exec("UPDATE vault_recovery_policy SET trash_keep_seconds = NULL, trash_max_bytes = NULL WHERE vault_id = $1",
                 pqxx::params{vaultId});
    mirror::Log::markMirrorLocal(txn);
    txn.exec(fmt::format("UPDATE files_trashed t SET held_since = CURRENT_TIMESTAMP WHERE t.vault_id = $1 AND {}", trash_detail::kWaits),
             pqxx::params{vaultId});
    mirror::Log::endMirrorLocal(txn);   // the rest of the transaction is the caller's
}

std::vector<uint32_t> Trash::empty(const std::vector<uint32_t>& ids, const Why why) {
    return Transactions::exec("Trash::empty", [&](pqxx::work& txn) { return empty(txn, ids, why); });
}

std::vector<uint32_t> Trash::empty(pqxx::work& txn, const std::vector<uint32_t>& ids, const Why why) {
    if (ids.empty()) return {};
    return mapRows(txn.exec(fmt::format("UPDATE files_trashed t SET emptied_at = CURRENT_TIMESTAMP, emptied_why = $2 "
                                        "WHERE t.id = ANY($1::int[]) AND {} RETURNING t.id", trash_detail::kWaits),
                            pqxx::params{trash_detail::idArray(ids), std::string(code(why))}),
                   [](const pqxx::row_ref r) { return r[0].as<uint32_t>(); });
}

uint32_t Trash::addContent(pqxx::work& txn, const Content& c) {
    const auto iv = c.sealed ? std::make_optional(c.sealed->first) : std::nullopt;
    const auto version = c.sealed ? std::make_optional(c.sealed->second) : std::nullopt;
    return txn.exec(pqxx::prepped{"add_replaced_content"},
                    pqxx::params{c.file_id, c.user, c.blob_id, std::string(c.cause), c.by_program, iv, version})
        .one_field().as<uint32_t>();
}

std::vector<Trash::Row> Trash::contentInBucketOnly(const uint32_t vaultId, const vh::crypto::id::ObjectUid& fileUid) {
    return Transactions::read("Trash::contentInBucketOnly", [&](pqxx::transaction_base& txn) {
        return sharedRows<trash_detail::Trashed>(
            txn.exec(fmt::format("SELECT t.* FROM files_trashed t WHERE t.vault_id = $1 AND t.content_of = $2::uuid "
                                 "AND t.blob_id IS NULL AND t.size_bytes > 0 AND {} ORDER BY t.id DESC", trash_detail::kWaits),
                     pqxx::params{vaultId, vh::crypto::id::toUuid(fileUid)}));
    });
}

void Trash::finishContent(const uint32_t vaultId) {
    Transactions::exec("Trash::finishContent", [&](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed SET deleted_at = NOW() WHERE vault_id = $1 AND content_of IS NOT NULL "
                 "AND emptied_at IS NOT NULL AND deleted_at IS NULL AND blob_id IS NULL", pqxx::params{vaultId});
    });
}

std::vector<int64_t> Trash::releaseBlobs(const std::vector<uint32_t>& ids) {
    if (ids.empty()) return {};
    return Transactions::exec("Trash::releaseBlobs", [&](pqxx::work& txn) {
        mirror::Log::markMirrorLocal(txn);   // what is on this disk is this server's matter
        return mapRows(txn.exec("WITH held AS (SELECT id, blob_id FROM files_trashed WHERE id = ANY($1::int[]) "
                                "              AND blob_id IS NOT NULL ORDER BY id FOR UPDATE) "
                                "UPDATE files_trashed t SET blob_id = NULL FROM held WHERE t.id = held.id RETURNING held.blob_id",
                                pqxx::params{trash_detail::idArray(ids)}),
                       [](const pqxx::row_ref r) { return r[0].as<int64_t>(); });
    });
}

void Trash::noteContent(pqxx::work& txn, const uint32_t vaultId, const vh::fs::model::File& f, const int64_t blobId) {
    txn.exec("UPDATE files_trashed SET blob_id = $3, encryption_iv = $4, encrypted_with_key_version = $5, content_hash = $6, "
             "  mime_type = $7, mode = $8, owner_uid = $9, group_gid = $10, created_at = to_timestamp($11::double precision), "
             "  modified_at = to_timestamp($12::double precision), created_by = $13, last_modified_by = $14 "
             "WHERE id = (SELECT id FROM files_trashed WHERE vault_id = $1 AND object_uid = $2::uuid AND deleted_at IS NULL "
             "            ORDER BY id DESC LIMIT 1)",
             pqxx::params{vaultId, vh::crypto::id::toUuid(*f.object_uid), blobId, f.encryption_iv,
                          f.encrypted_with_key_version, f.content_hash, f.mime_type,
                          f.mode ? std::optional(static_cast<int>(*f.mode)) : std::nullopt, f.owner_uid, f.group_gid,
                          static_cast<double>(f.created_at), static_cast<double>(f.updated_at), f.created_by,
                          f.last_modified_by});
}

bool Trash::setContent(pqxx::work& txn, const uint32_t id, const int64_t blobId, const std::string& iv,
                       const unsigned int keyVersion) {
    return txn.exec(fmt::format("UPDATE files_trashed t SET blob_id = $2, encryption_iv = $3, encrypted_with_key_version = $4 "
                                "WHERE t.id = $1 AND {} AND t.blob_id IS NULL", trash_detail::kWaits),
                    pqxx::params{id, blobId, iv, keyVersion})
               .affected_rows() > 0;
}

bool Trash::keepHere(const uint32_t id) {
    return Transactions::exec("Trash::keepHere", [&](pqxx::work& txn) {
        return txn.exec(fmt::format("UPDATE files_trashed t SET cause = 'sync' WHERE t.id = $1 AND {} AND t.blob_id IS NOT NULL",
                                    trash_detail::kWaits), pqxx::params{id}).affected_rows() > 0;
    });
}

bool Trash::isLive(const uint32_t vaultId, const vh::crypto::id::ObjectUid& uid) {
    return Transactions::read("Trash::isLive", [&](pqxx::transaction_base& txn) {
        return txn.exec("SELECT EXISTS (SELECT 1 FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                        "WHERE e.vault_id = $1 AND f.object_uid = $2::uuid)",
                        pqxx::params{vaultId, vh::crypto::id::toUuid(uid)}).one_field().as<bool>();
    });
}

std::optional<unsigned int> Trash::bringBack(pqxx::work& txn, const trash_detail::Trashed& row, const Place& place) {
    // Held until the commit: a purge that wants the row waits here, and finds it ended.
    if (txn.exec(fmt::format("SELECT 1 FROM files_trashed t WHERE t.id = $1 AND {} FOR UPDATE", trash_detail::kWaits), pqxx::params{row.id})
            .empty())
        return std::nullopt;
    const auto entry = txn.exec(
        "INSERT INTO fs_entry (vault_id, parent_id, name, base32_alias, created_by, last_modified_by, created_at, updated_at, "
        "  path, inode, mode, owner_uid, group_gid, is_hidden, is_system) "
        "VALUES ($1, $2, $3, $4, $5, $6, COALESCE(to_timestamp($7::double precision), NOW()), "
        "  COALESCE(to_timestamp($8::double precision), NOW()), $9, $10, $11, $12, $13, $14, false) "
        "ON CONFLICT DO NOTHING RETURNING id",
        pqxx::params{row.vault_id, place.parent_id, place.name, place.base32_alias, row.created_by.value_or(place.user_id),
                     row.last_modified_by.value_or(place.user_id),
                     row.created_at ? std::optional(static_cast<double>(*row.created_at)) : std::nullopt,
                     row.modified_at ? std::optional(static_cast<double>(*row.modified_at)) : std::nullopt, place.path,
                     static_cast<int64_t>(place.inode), row.mode.value_or(0644), row.owner_uid, row.group_gid,
                     place.name.starts_with('.')});
    if (entry.empty()) return std::nullopt;
    const auto id = entry[0][0].as<unsigned int>();
    const auto uid = row.object_uid ? *row.object_uid : vh::crypto::id::newObjectUid();
    txn.exec("INSERT INTO files (fs_entry_id, size_bytes, mime_type, content_hash, encryption_iv, encrypted_with_key_version, "
             "  object_uid) VALUES ($1, $2, $3, $4, $5, $6, $7::uuid)",
             pqxx::params{id, row.size_bytes, row.mime_type, place.content_hash, place.encryption_iv, place.key_version,
                          vh::crypto::id::toUuid(uid)});
    txn.exec(pqxx::prepped{"insert_file_activity"}, pqxx::params{id, place.user_id, "restored"});
    Directory::addToAncestorStats(txn, place.parent_id, static_cast<int64_t>(row.size_bytes), 1, 0);
    // After the live row is there: that makes it a restore in the replication log (migration 160), not a purge.
    txn.exec("UPDATE files_trashed SET deleted_at = NOW() WHERE id = $1", pqxx::params{row.id});
    if (place.facts) ContentFacts::put(txn, row.vault_id, *place.facts);
    return id;
}

bool Trash::finishRestored(const uint32_t id) {
    return Transactions::exec("Trash::finishRestored", [&](pqxx::work& txn) {
        return txn.exec(fmt::format("UPDATE files_trashed t SET deleted_at = NOW() WHERE t.id = $1 AND {}", trash_detail::kWaits),
                        pqxx::params{id}).affected_rows() > 0;
    });
}

std::vector<Trash::Held> Trash::heldHere(const std::optional<uint32_t> vaultId) {
    return Transactions::read("Trash::heldHere", [&](pqxx::transaction_base& txn) {
        return mapRows(
            txn.exec(fmt::format("SELECT t.id, t.vault_id, b.id, b.storage_name, b.cipher_bytes, NOT ({1}), {2}, "
                                 "  COALESCE((SELECT m.role FROM mirror_vault m WHERE m.vault_id = t.vault_id "
                                 "            AND m.role IN ('mirror', 'orphaned')), ''), "
                                 "  rtrim(v.mount_point), "
                                 "  (SELECT oc.event_id FROM outside_change oc WHERE oc.id = t.outside AND {0}), "
                                 "  NOT EXISTS (SELECT 1 FROM outside_change oc WHERE oc.id = t.outside AND t.id IN (oc.mine_kept, oc.theirs_kept)), {4} "
                                 "FROM files_trashed t JOIN recovery_blob b ON b.id = t.blob_id JOIN vault v ON v.id = t.vault_id "
                                 "WHERE {3} AND ($1::int IS NULL OR t.vault_id = $1) ORDER BY t.held_since, t.id",
                                 trash_detail::kUndecided, trash_detail::kNothingElseKeeps, trash_detail::kInSyncWindow,
                                 trash_detail::kWaits, trash_detail::kDecided),
                     pqxx::params{vaultId}),
            [](const pqxx::row_ref r) {
                return Held{.id = r[0].as<uint32_t>(), .vault_id = r[1].as<uint32_t>(), .blob_id = r[2].as<int64_t>(),
                            .storage_name = r[3].as<std::string>(), .alias = r[8].as<std::string>(), .bytes = r[4].as<uint64_t>(),
                            .shared = r[5].as<bool>(), .in_sync_window = r[6].as<bool>(),
                            .outside = r[9].as<std::optional<uint64_t>>(), .in_between = !r[9].is_null() && r[10].as<bool>(),
                            .decided = r[11].as<bool>(),
                            .role = r[7].as<std::string>()};
            });
    });
}

Trash::Usage Trash::emptiedForDisk(const std::chrono::seconds within) {
    return Transactions::read("Trash::emptiedForDisk", [&](pqxx::transaction_base& txn) {
        const auto r = txn.exec("SELECT count(*), COALESCE(sum(size_bytes), 0)::bigint FROM files_trashed "
                                "WHERE emptied_why = 'disk' AND emptied_at > CURRENT_TIMESTAMP - make_interval(secs => $1)",
                                pqxx::params{static_cast<double>(within.count())}).one_row();
        return Usage{.files = r[0].as<uint64_t>(), .bytes = r[1].as<uint64_t>()};
    });
}

void Trash::noteObject(const uint32_t vaultId, const std::string& objectUid, const std::string& path) {
    Transactions::exec("Trash::noteObject", [&](pqxx::work& txn) {
        txn.exec("UPDATE files_trashed t SET remote_etag = "
                 "  COALESCE(i.etag, 'iv:' || NULLIF(i.encryption_iv, ''), 'hash:' || i.content_hash, '') "
                 "FROM remote_object_index i WHERE t.vault_id = $1 AND t.path = $3 AND t.deleted_at IS NULL "
                 "  AND t.object_uid = $2::uuid AND i.vault_id = t.vault_id AND i.object_key = ltrim(t.path, '/')",
                 pqxx::params{vaultId, objectUid, path});
    });
}

bool Trash::keptByVersion(const uint32_t vaultId, const std::string& iv, const unsigned int keyVersion) {
    if (iv.empty()) return false;
    return Transactions::read("Trash::keptByVersion", [&](pqxx::transaction_base& txn) {
        return txn.exec("SELECT EXISTS (SELECT 1 FROM recovery_blob b JOIN file_versions v ON v.blob_id = b.id "
                        "WHERE b.vault_id = $1 AND b.encryption_iv = $2 AND b.key_version = $3)",
                        pqxx::params{vaultId, iv, keyVersion}).one_field().as<bool>();
    });
}

uint64_t Trash::hereBytes(const std::optional<uint32_t> vaultId) {
    return Transactions::read("Trash::hereBytes", [&](pqxx::transaction_base& txn) {
        return txn.exec(fmt::format("SELECT COALESCE(sum(b.cipher_bytes), 0)::bigint FROM recovery_blob b "
                                    "WHERE ($1::int IS NULL OR b.vault_id = $1) AND {} AND EXISTS (SELECT 1 FROM files_trashed t "
                                    "  WHERE t.blob_id = b.id AND {})", trash_detail::kNothingElseKeeps, trash_detail::kWaits),
                        pqxx::params{vaultId}).one_field().as<uint64_t>();
    });
}

uint64_t Trash::countedBytes(const std::optional<uint32_t> vaultId, const bool withDecided) {
    return Transactions::read("Trash::countedBytes", [&](pqxx::transaction_base& txn) {
        return txn.exec(fmt::format("SELECT COALESCE(sum(b.cipher_bytes), 0)::bigint FROM recovery_blob b "
                                    "WHERE ($1::int IS NULL OR b.vault_id = $1) AND {} AND EXISTS (SELECT 1 FROM files_trashed t "
                                    "  WHERE t.blob_id = b.id AND {} AND NOT {} AND NOT {} AND ($2 OR NOT {}))",
                                    trash_detail::kNothingElseKeeps, trash_detail::kWaits, trash_detail::kInSyncWindow,
                                    trash_detail::kUndecided, trash_detail::kDecided),
                        pqxx::params{vaultId, withDecided}).one_field().as<uint64_t>();
    });
}

std::unordered_set<uint32_t> Trash::undecided(const uint32_t vaultId) {
    return trash_detail::idsWhere(vaultId, trash_detail::kUndecided);
}

std::unordered_set<uint32_t> Trash::inSyncWindow(const uint32_t vaultId) {
    return trash_detail::idsWhere(vaultId, trash_detail::kInSyncWindow);
}

uint64_t Trash::undecidedBytes(const std::optional<uint32_t> vaultId) {
    return Transactions::read("Trash::undecidedBytes", [&](pqxx::transaction_base& txn) {
        return txn.exec(fmt::format("SELECT COALESCE(sum(b.cipher_bytes), 0)::bigint FROM recovery_blob b "
                                    "WHERE ($1::int IS NULL OR b.vault_id = $1) AND {} AND EXISTS (SELECT 1 FROM files_trashed t "
                                    "  WHERE t.blob_id = b.id AND {} AND {})", trash_detail::kNothingElseKeeps,
                                    trash_detail::kWaits, trash_detail::kUndecided),
                        pqxx::params{vaultId}).one_field().as<uint64_t>();
    });
}

Trash::Usage Trash::usage(const uint32_t vaultId) {
    auto out = Transactions::read("Trash::usage", [&](pqxx::transaction_base& txn) {
        const auto r = txn.exec(fmt::format("SELECT count(*), COALESCE(sum(t.size_bytes), 0)::bigint FROM files_trashed t "
                                            "WHERE t.vault_id = $1 AND {}", trash_detail::kWaits), pqxx::params{vaultId}).one_row();
        return Usage{.files = r[0].as<uint64_t>(), .bytes = r[1].as<uint64_t>(), .here_bytes = 0};
    });
    out.here_bytes = hereBytes(vaultId);
    return out;
}

Trash::Usage Trash::olderThan(const uint32_t vaultId, const int64_t keepSeconds) {
    return Transactions::read("Trash::olderThan", [&](pqxx::transaction_base& txn) {
        const auto r = txn.exec(fmt::format("SELECT count(*), COALESCE(sum(t.size_bytes), 0)::bigint FROM files_trashed t "
                                            "WHERE t.vault_id = $1 AND {} "
                                            "AND t.held_since <= CURRENT_TIMESTAMP - make_interval(secs => $2) AND NOT {} AND NOT {}",
                                            trash_detail::kWaits, trash_detail::kInSyncWindow, trash_detail::kUndecided),
                                pqxx::params{vaultId, static_cast<double>(keepSeconds)}).one_row();
        return Usage{.files = r[0].as<uint64_t>(), .bytes = r[1].as<uint64_t>(), .here_bytes = 0};
    });
}

Trash::Files Trash::filesAt(const uint32_t vaultId, const std::vector<std::string>& paths, const uint64_t above) {
    // Below a path: compared by its beginning, as names may hold what LIKE reads as a pattern.
    constexpr std::string_view kAt = "FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                                     "WHERE e.vault_id = $1 AND EXISTS (SELECT 1 FROM jsonb_array_elements_text($2::jsonb) p "
                                     "  WHERE p = '/' OR e.path = p OR starts_with(e.path, p || '/'))";
    return Transactions::read("Trash::filesAt", [&](pqxx::transaction_base& txn) {
        const auto json = nlohmann::json(paths).dump();
        const auto r = txn.exec(fmt::format("SELECT count(*), COALESCE(sum(f.size_bytes), 0)::bigint, "
                                            "  count(*) FILTER (WHERE f.size_bytes > $3) {}", kAt),
                                pqxx::params{vaultId, json, above}).one_row();
        Files out{.files = r[0].as<uint64_t>(), .bytes = r[1].as<uint64_t>(), .large = {}, .larger = r[2].as<uint64_t>()};
        if (out.larger)
            out.large = mapRows(txn.exec(fmt::format("SELECT e.id {} AND f.size_bytes > $3 ORDER BY f.size_bytes DESC LIMIT 100", kAt),
                                         pqxx::params{vaultId, json, above}),
                                [](const pqxx::row_ref row) { return row[0].as<uint32_t>(); });
        return out;
    });
}

std::map<uint32_t, std::string> Trash::accountNames(const std::vector<uint32_t>& ids) {
    std::map<uint32_t, std::string> out;
    if (ids.empty()) return out;
    Transactions::read("Trash::accountNames", [&](pqxx::transaction_base& txn) {
        for (const auto& row : txn.exec("SELECT id, name FROM users WHERE id = ANY($1::int[])", pqxx::params{trash_detail::idArray(ids)}))
            out.insert_or_assign(row[0].as<uint32_t>(), row[1].as<std::string>());
    });
    return out;
}

Trash::Setting Trash::setting(const uint32_t vaultId) {
    return Transactions::read("Trash::setting", [&](pqxx::transaction_base& txn) -> Setting {
        const auto res = txn.exec("SELECT trash_keep_seconds, trash_max_bytes FROM vault_recovery_policy WHERE vault_id = $1",
                                  pqxx::params{vaultId});
        if (res.empty()) return {};
        return {.keep_seconds = res[0][0].as<std::optional<int64_t>>(), .max_bytes = res[0][1].as<std::optional<uint64_t>>()};
    });
}

void Trash::setSetting(const uint32_t vaultId, const Setting& setting, const std::optional<uint32_t> by) {
    Transactions::exec("Trash::setSetting", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO vault_recovery_policy (vault_id, trash_keep_seconds, trash_max_bytes, updated_by) "
                 "VALUES ($1, $2, $3, $4) ON CONFLICT (vault_id) DO UPDATE SET trash_keep_seconds = EXCLUDED.trash_keep_seconds, "
                 "  trash_max_bytes = EXCLUDED.trash_max_bytes, updated_at = CURRENT_TIMESTAMP, updated_by = EXCLUDED.updated_by",
                 pqxx::params{vaultId, setting.keep_seconds, setting.max_bytes, by});
    });
}

}
