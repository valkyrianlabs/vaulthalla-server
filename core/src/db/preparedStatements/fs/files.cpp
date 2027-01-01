#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedFiles() const {
    conn_->prepare("update_file_only",
                   "WITH updated_entry AS ("
                   "  UPDATE fs_entry "
                   "  SET last_modified_by = $7, updated_at = COALESCE(to_timestamp($8::double precision), NOW()) "
                   "  WHERE id = $1 "
                   "  RETURNING id"
                   ") "
                   "UPDATE files SET size_bytes = $2, mime_type = $3, content_hash = $4, "
                   "encryption_iv = $5, encrypted_with_key_version = $6 "
                   "WHERE fs_entry_id = (SELECT id FROM updated_entry)");

    conn_->prepare("upsert_file_full",
                   "WITH upsert_entry AS ("
                   "  INSERT INTO fs_entry (vault_id, parent_id, name, base32_alias, created_by, last_modified_by, path, inode, mode, owner_uid, group_gid, is_hidden, is_system) "
                   "  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) "
                   "  ON CONFLICT (parent_id, name) DO UPDATE SET "
                   "    last_modified_by = EXCLUDED.last_modified_by, "
                   "    parent_id = EXCLUDED.parent_id, "
                   "    inode = EXCLUDED.inode, "
                   "    mode = EXCLUDED.mode, "
                   "    owner_uid = EXCLUDED.owner_uid, "
                   "    group_gid = EXCLUDED.group_gid, "
                   "    is_hidden = EXCLUDED.is_hidden, "
                   "    is_system = EXCLUDED.is_system, "
                   "    updated_at = NOW() "
                   // Only for the backing file the row names: the new content of another one would leave the row
                   // describing bytes that are not at its alias (no row returned: File::PathTaken).
                   "  WHERE fs_entry.base32_alias IS NOT DISTINCT FROM EXCLUDED.base32_alias "
                   "  RETURNING id"
                   ") "
                   // object_uid ($19) only names a new row: an existing one keeps its uid (it never changes).
                   "INSERT INTO files (fs_entry_id, size_bytes, mime_type, content_hash, encryption_iv, encrypted_with_key_version, object_uid) "
                   "SELECT id, $14, $15, $16, $17, $18, $19 FROM upsert_entry "
                   "ON CONFLICT (fs_entry_id) DO UPDATE SET "
                   "  size_bytes = EXCLUDED.size_bytes, "
                   "  mime_type = EXCLUDED.mime_type, "
                   "  content_hash = EXCLUDED.content_hash, "
                   "  encryption_iv = EXCLUDED.encryption_iv, "
                   "  encrypted_with_key_version = EXCLUDED.encrypted_with_key_version "
                   "RETURNING fs_entry_id, object_uid");

    conn_->prepare("get_file_object_uid_by_inode",
                   "SELECT f.object_uid FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE e.inode = $1");

    conn_->prepare("get_file_mime_type",
                   "SELECT f.mime_type FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    // A file goes to the trash: its row there says all its rows said (migration 209), so a restore brings all of it back.
    // Each: $1 user, $2 backing path, $3 the content this server holds (recovery_blob), $4 cause, $5 a program's work.
    // Where objects lie under their files' names: the one that is there now. The name can be used again.
    const std::string objectThere =
        "(SELECT COALESCE(i.etag, 'iv:' || NULLIF(i.encryption_iv, ''), 'hash:' || i.content_hash, '') "
        " FROM remote_object_index i JOIN s3 ON s3.vault_id = i.vault_id "
        " WHERE i.vault_id = fs.vault_id AND s3.storage_layout <> 'opaque_v1' "
        "   AND i.object_key = ltrim(fs.path, '/') ORDER BY i.id LIMIT 1)";
    const auto trashed = [&](const std::string& which) {
        return "WITH target AS ("
               "  SELECT fs.*, f.size_bytes AS bytes, f.object_uid, f.mime_type, f.content_hash, f.encryption_iv, "
               "         f.encrypted_with_key_version, " + objectThere + " AS remote_etag "
               "  FROM fs_entry fs JOIN files f ON f.fs_entry_id = fs.id "
               "  WHERE " + which +
               "), moved AS ("
               "  INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias, size_bytes, trashed_at, trashed_by, "
               "      object_uid, blob_id, cause, by_program, elsewhere, remote_etag, encryption_iv, encrypted_with_key_version, "
               "      content_hash, mime_type, mode, owner_uid, group_gid, created_at, modified_at, created_by, "
               "      last_modified_by) "
               "  SELECT vault_id, path, $2, base32_alias, bytes, NOW(), $1, object_uid, $3, $4, $5, $6, remote_etag, "
               "      encryption_iv, encrypted_with_key_version, content_hash, mime_type, mode, owner_uid, group_gid, "
               "      created_at, updated_at, created_by, last_modified_by "
               "  FROM target RETURNING id"
               "), removed AS ("
               "  DELETE FROM files WHERE fs_entry_id IN (SELECT id FROM target)"
               ") "
               "DELETE FROM fs_entry WHERE id IN (SELECT id FROM target) RETURNING (SELECT id FROM moved LIMIT 1)";
    };
    conn_->prepare("mark_file_trashed", trashed("fs.vault_id = $7 AND fs.path = $8"));
    conn_->prepare("mark_file_trashed_by_id", trashed("fs.id = $7"));

    // What a file holds now, for the trash, as another content is about to take its place (migration 210). No backing path
    // and no alias: those are the file's, which goes on. $1 file, $2 user, $3 blob, $4 cause, $5 a program's work, $6 and
    // $7 what the blob is sealed with, when it isn't as the file's row says.
    conn_->prepare("add_replaced_content",
                   "INSERT INTO files_trashed (vault_id, path, backing_path, base32_alias, size_bytes, trashed_at, trashed_by, "
                   "    content_of, blob_id, cause, by_program, remote_etag, encryption_iv, encrypted_with_key_version, "
                   "    content_hash, mime_type, mode, owner_uid, group_gid, created_at, modified_at, created_by, last_modified_by) "
                   "SELECT fs.vault_id, fs.path, '', '', f.size_bytes, NOW(), $2, f.object_uid, $3, $4, $5, " + objectThere + ", "
                   "    COALESCE($6, f.encryption_iv), COALESCE($7, f.encrypted_with_key_version), "
                   "    CASE WHEN $6 IS NULL THEN f.content_hash END, f.mime_type, fs.mode, fs.owner_uid, fs.group_gid, "
                   "    fs.created_at, fs.updated_at, fs.created_by, fs.last_modified_by "
                   "FROM fs_entry fs JOIN files f ON f.fs_entry_id = fs.id WHERE fs.id = $1 RETURNING id");

    // A program saves one file again and again: of the ones it put in the trash under one name, those that waited less than
    // an hour after the one before them go when the next one comes. The first and the last of an hour stay.
    conn_->prepare("thin_trashed_saves",
                   "WITH w AS (SELECT id, held_since, by_program, row_number() OVER (ORDER BY id DESC) AS n "
                   "  FROM files_trashed WHERE vault_id = $1 AND path = $2 AND deleted_at IS NULL AND emptied_at IS NULL "
                   "  ORDER BY id DESC LIMIT 3) "
                   "UPDATE files_trashed t SET emptied_at = CURRENT_TIMESTAMP, emptied_why = 'superseded' FROM w, w before, w now "
                   "WHERE t.id = w.id AND w.n = 2 AND before.n = 3 AND now.n = 1 AND w.by_program AND now.by_program "
                   "  AND w.held_since < before.held_since + INTERVAL '1 hour' RETURNING t.id");

    conn_->prepare("list_trashed_files",
                   "SELECT * FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL");

    conn_->prepare("mark_trashed_file_deleted_by_base32_alias",
                   "UPDATE files_trashed SET deleted_at = NOW() "
                   "WHERE base32_alias = $1 AND deleted_at IS NULL");

    conn_->prepare("mark_trashed_file_deleted_by_id",
                   "UPDATE files_trashed SET deleted_at = NOW() "
                   "WHERE id = $1 AND deleted_at IS NULL");

    conn_->prepare("list_files_in_dir",
                   "SELECT f.*, fs.* "
                   "FROM fs_entry fs "
                   "JOIN files f ON fs.id = f.fs_entry_id "
                   "WHERE fs.vault_id = $1 AND fs.path LIKE $2 AND fs.path NOT LIKE $3");

    conn_->prepare("list_files_in_dir_recursive",
                   "SELECT f.*, fs.* "
                   "FROM fs_entry fs "
                   "JOIN files f ON fs.id = f.fs_entry_id "
                   "WHERE fs.vault_id = $1 AND fs.path LIKE $2");

    conn_->prepare("get_file_by_id",
                   "SELECT f.*, fs.* "
                   "FROM fs_entry fs "
                   "JOIN files f ON fs.id = f.fs_entry_id "
                   "WHERE fs.id = $1");

    conn_->prepare("get_file_by_path",
                   "SELECT f.*, fs.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    conn_->prepare("get_file_by_base32_alias",
                   "SELECT f.*, fs.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.base32_alias = $1");

    conn_->prepare("get_file_by_inode",
                   "SELECT f.*, fs.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.inode = $1");

    conn_->prepare("list_files_in_dir_by_parent_id",
                   "SELECT f.*, fs.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.parent_id = $1 AND fs.id != 1");

    conn_->prepare("list_files_in_dir_by_parent_id_recursive",
                   "WITH RECURSIVE dir_tree AS ("
                   "    SELECT fs.*, f.* "
                   "    FROM fs_entry fs "
                   "    JOIN files f ON fs.id = f.fs_entry_id "
                   "    WHERE fs.parent_id = $1 "
                   "  UNION ALL "
                   "   SELECT fs2.*, f2.* "
                   "   FROM fs_entry fs2 "
                   "   JOIN files f2 ON fs2.id = f2.fs_entry_id "
                   "   JOIN dir_tree dt ON fs2.parent_id = dt.id "
                   ") "
                   "SELECT * FROM dir_tree");

    conn_->prepare("get_file_id_by_path",
                   "SELECT fs.id "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    conn_->prepare("get_file_size_bytes", "SELECT size_bytes FROM files WHERE fs_entry_id = $1");

    conn_->prepare("get_file_size_by_inode",
                   "SELECT f.size_bytes "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.inode = $1");

    conn_->prepare("get_file_parent_id_and_size",
                   "SELECT fs.parent_id, f.size_bytes "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.id = $1");

    conn_->prepare("get_file_parent_id_and_size_by_path",
                   "SELECT fs.parent_id, f.size_bytes "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    conn_->prepare("get_file_parent_id_and_size_by_inode",
                   "SELECT fs.parent_id, f.size_bytes "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.inode = $1");

    conn_->prepare("is_file",
                   "SELECT EXISTS (SELECT 1 FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2)");

    conn_->prepare("get_file_encryption_iv_and_version",
                   "SELECT f.encryption_iv, f.encrypted_with_key_version "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    conn_->prepare("get_file_content_hash",
                   "SELECT content_hash FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND fs.path = $2");

    // One lock order for an entry's rows, fs_entry before its type row (design/peers/mirror.md "As built: following the
    // core", the trigger deadlock): the entry's row is locked first (the InitPlan runs before the files row is read
    // for update), as every other writer of a files row does by updating fs_entry first. The replication log's type
    // trigger takes the same lock; taken after the files row, it could cross with a writer of fs_entry then files.
    conn_->prepare("set_file_encryption_iv_and_version",
                   R"(UPDATE files f
       SET encryption_iv = $3, encrypted_with_key_version = $4
       WHERE f.fs_entry_id = (SELECT fs.id FROM fs_entry fs WHERE fs.vault_id = $1 AND fs.path = $2
                              FOR NO KEY UPDATE))");

    // Key rotation commits a file's new IV only if the row still describes the ciphertext that was re-encrypted.
    //
    // These two re-seal the same plaintext (a key rotation, a format or layout conversion, a re-sealed download), so
    // what an S3 gateway PUT recorded about the file still holds: its record follows the file to the new IV
    // (s3_gateway_object.file_generation, db::query::s3::ObjectState). The record moves only from the IV being
    // replaced, so where the file's row turns out not to be that generation any more (the update below then changes
    // nothing), the record names an IV the file does not have, before as after, and counts for nothing.
    conn_->prepare("compare_and_set_file_encryption_iv_and_version",
                   R"(WITH gateway_record AS (
           UPDATE s3_gateway_object o SET file_generation = $3
           WHERE o.vault_id = $1 AND o.object_key = SUBSTRING($2::text FROM 2) AND o.file_generation = $5
       )
       UPDATE files f
       SET encryption_iv = $3, encrypted_with_key_version = $4
       WHERE f.fs_entry_id = (SELECT fs.id FROM fs_entry fs WHERE fs.vault_id = $1 AND fs.path = $2
                              FOR NO KEY UPDATE)
         AND f.encryption_iv IS NOT DISTINCT FROM $5
         AND f.encrypted_with_key_version IS NOT DISTINCT FROM $6)");
    // The same, with the new generation's sealed-bytes hash (a key rotation: a mirror checks fetched bytes against it).
    conn_->prepare("compare_and_set_file_encryption_iv_version_and_hash",
                   R"(WITH gateway_record AS (
           UPDATE s3_gateway_object o SET file_generation = $3
           WHERE o.vault_id = $1 AND o.object_key = SUBSTRING($2::text FROM 2) AND o.file_generation = $5
       )
       UPDATE files f
       SET encryption_iv = $3, encrypted_with_key_version = $4, content_hash = $7
       WHERE f.fs_entry_id = (SELECT fs.id FROM fs_entry fs WHERE fs.vault_id = $1 AND fs.path = $2
                              FOR NO KEY UPDATE)
         AND f.encryption_iv IS NOT DISTINCT FROM $5
         AND f.encrypted_with_key_version IS NOT DISTINCT FROM $6)");

    // Empty files and legacy plaintext have no IV: nothing sealed, nothing for a key rotation to re-encrypt.
    // A key rotation's pending files. Versions a key salvage names are left out (key-backup.md "Salvage"): their files
    // are re-keyed by the salvage pass or unrecoverable, and the rotation's outgoing key can't decrypt them.
    conn_->prepare("get_files_older_than_key_version",
                   "SELECT fs.*, f.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 AND f.encrypted_with_key_version < $2 "
                   "AND f.encryption_iv IS NOT NULL AND f.encryption_iv <> '' "
                   "AND NOT EXISTS (SELECT 1 FROM vault_key_salvage s WHERE s.vault_id = fs.vault_id "
                   "                AND f.encrypted_with_key_version = ANY (s.versions))");

    conn_->prepare("get_n_largest_files",
                   "SELECT fs.*, f.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1 "
                   "ORDER BY f.size_bytes DESC "
                   "LIMIT $2");

    conn_->prepare("get_all_files",
                   "SELECT fs.*, f.* "
                   "FROM files f "
                   "JOIN fs_entry fs ON f.fs_entry_id = fs.id "
                   "WHERE fs.vault_id = $1");

    conn_->prepare("get_top_extensions_by_size",
                   R"SQL(
    SELECT
        ext,
        SUM(f.size_bytes)::bigint AS total_bytes
    FROM files f
    JOIN fs_entry fs ON fs.id = f.fs_entry_id
    CROSS JOIN LATERAL (
        SELECT
            CASE
                -- ignore hidden dotfiles like ".bashrc" (treat as no extension)
                WHEN fs.name LIKE '.%' THEN NULL

                -- if there's no dot, or dot is last char => no extension
                WHEN position('.' in fs.name) = 0 THEN NULL
                WHEN right(fs.name, 1) = '.' THEN NULL

                -- take substring after last dot
                ELSE lower(regexp_replace(fs.name, '^.*\.', ''))
            END AS ext
    ) x
    WHERE fs.vault_id = $1
      AND x.ext IS NOT NULL
      AND x.ext <> ''
    GROUP BY ext
    ORDER BY total_bytes DESC
    LIMIT $2
)SQL");

    // The file's last activity goes on, when it was this person's upload.
    conn_->prepare("continue_file_activity",
                   "UPDATE file_activity SET timestamp = CURRENT_TIMESTAMP "
                   "WHERE id = (SELECT max(id) FROM file_activity WHERE file_id = $1) "
                   "  AND user_id IS NOT DISTINCT FROM $2::integer AND action IN ('created', 'modified') "
                   "  AND timestamp > CURRENT_TIMESTAMP - INTERVAL '1 day'");   // later it is a change of its own

    conn_->prepare("insert_file_activity",
                   "INSERT INTO file_activity (file_id, user_id, action) "
                   "VALUES ($1, $2, $3)");
}
