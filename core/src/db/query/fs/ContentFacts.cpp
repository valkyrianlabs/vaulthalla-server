#include "db/query/fs/ContentFacts.hpp"

#include "db/Rows.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "fs/model/File.hpp"

#include <algorithm>

namespace vh::db::query::fs {

void ContentFacts::put(pqxx::work& txn, const vh::fs::model::File& file) {
    if (file.facts && file.vault_id && file.facts->generation == file.encryption_iv)
        put(txn, static_cast<uint32_t>(*file.vault_id), *file.facts);
}

void ContentFacts::put(pqxx::work& txn, const uint32_t vaultId, const vh::vault::facts::Facts& f) {
    if (f.generation.empty()) return;
    const auto print = f.fingerprint ? std::make_optional(encoding::to_hex_bytea({f.fingerprint->begin(), f.fingerprint->end()}))
                                     : std::nullopt;
    txn.exec("INSERT INTO content_facts (vault_id, generation, fingerprint, modified_at) "
             "VALUES ($1, $2, $3::bytea, COALESCE(to_timestamp($4::double precision), "
             "  (SELECT modified_at FROM content_facts WHERE vault_id = $1 AND generation = $5))) "
             "ON CONFLICT (vault_id, generation) DO UPDATE SET fingerprint = COALESCE(EXCLUDED.fingerprint, content_facts.fingerprint), "
             "  modified_at = COALESCE(EXCLUDED.modified_at, content_facts.modified_at)",
             pqxx::params{vaultId, f.generation, print,
                          f.modified_at ? std::optional(static_cast<double>(*f.modified_at)) : std::nullopt, f.resealed_from});
}

std::map<std::string, ContentFacts::Known> ContentFacts::of(const uint32_t vaultId, const std::vector<std::string>& generations) {
    std::map<std::string, Known> out;
    if (generations.empty()) return out;
    std::string array = "{";   // base64 and hex: nothing to escape inside the quotes
    for (const auto& g : generations) array += (array.size() > 1 ? ",\"" : "\"") + g + '"';
    array += '}';
    Transactions::read("ContentFacts::of", [&](pqxx::transaction_base& txn) {
        for (const auto row : txn.exec("SELECT generation, fingerprint::text, extract(epoch FROM modified_at)::bigint "
                                       "FROM content_facts WHERE vault_id = $1 AND generation = ANY($2::text[])",
                                       pqxx::params{vaultId, array})) {
            Known k;
            if (!row[1].is_null()) {
                const auto bytes = encoding::from_hex_bytea(row[1].as<std::string>());
                if (k.fingerprint.emplace(); bytes.size() == k.fingerprint->size()) std::ranges::copy(bytes, k.fingerprint->begin());
                else k.fingerprint.reset();
            }
            if (!row[2].is_null()) k.modified_at = static_cast<std::time_t>(row[2].as<int64_t>());
            out.emplace(row[0].as<std::string>(), k);
        }
    });
    return out;
}

uint64_t ContentFacts::sweep() {
    return Transactions::exec("ContentFacts::sweep", [&](pqxx::work& txn) {
        return static_cast<uint64_t>(
            txn.exec("DELETE FROM content_facts c "
                     "WHERE NOT EXISTS (SELECT 1 FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                     "                  WHERE e.vault_id = c.vault_id AND f.encryption_iv = c.generation) "
                     "  AND NOT EXISTS (SELECT 1 FROM recovery_blob b WHERE b.vault_id = c.vault_id AND b.encryption_iv = c.generation) "
                     "  AND NOT EXISTS (SELECT 1 FROM files_trashed t WHERE t.vault_id = c.vault_id "
                     "                  AND t.encryption_iv = c.generation AND t.deleted_at IS NULL) "
                     // A layout migration seals contents again, and puts the new generations on the rows at its cutover.
                     "  AND NOT EXISTS (SELECT 1 FROM vault_layout_migration m WHERE m.vault_id = c.vault_id AND m.cutover_at IS NULL)")
                .affected_rows());
    });
}

std::vector<Earlier::Content> Earlier::at(const uint32_t vaultId, const std::string& path, const std::optional<uint32_t> fileId,
                                          const std::size_t limit) {
    return Transactions::read("Earlier::at", [&](pqxx::transaction_base& txn) {
        return mapRows(
            txn.exec("SELECT generation, key_version, size_bytes, extract(epoch FROM since)::bigint, in_trash, id FROM ("
                     "  SELECT t.encryption_iv AS generation, COALESCE(t.encrypted_with_key_version, 0) AS key_version, "
                     "    t.size_bytes, COALESCE(t.modified_at, t.trashed_at::timestamptz) AS since, true AS in_trash, t.id::bigint AS id "
                     "  FROM files_trashed t "
                     "  WHERE t.vault_id = $1 AND t.deleted_at IS NULL AND t.emptied_at IS NULL AND COALESCE(t.encryption_iv, '') <> '' "
                     "    AND (t.path = $2 OR t.content_of = (SELECT object_uid FROM files WHERE fs_entry_id = $3)) "
                     "  UNION ALL "
                     "  SELECT b.encryption_iv, b.key_version, v.size_bytes, COALESCE(v.source_updated_at, v.created_at), false, v.id "
                     "  FROM file_versions v JOIN recovery_blob b ON b.id = v.blob_id "
                     "  WHERE v.vault_id = $1 AND b.encryption_iv <> '' AND (v.file_id = $3 OR (v.file_id IS NULL AND v.path = $2)) "
                     ") known ORDER BY since DESC, id DESC LIMIT $4",
                     pqxx::params{vaultId, path, fileId, static_cast<int64_t>(limit)}),
            [](const pqxx::row_ref r) {
                return Content{.generation = r[0].as<std::string>(), .key_version = r[1].as<unsigned int>(),
                               .size_bytes = r[2].as<uint64_t>(), .since = static_cast<std::time_t>(r[3].as<int64_t>()),
                               .in_trash = r[4].as<bool>(), .id = r[5].as<int64_t>()};
            });
    });
}

}
