#pragma once

#include <pqxx/pqxx>

#include <string>

namespace vh::test {

// The schema as 1.43.0 leaves it, as far as the trash goes: without migration 209, so that applying the directory runs it.
inline void undoTrashKeeps(pqxx::work& txn) {
    txn.exec("DROP TRIGGER vh_trash_ended ON files_trashed");
    txn.exec("DROP FUNCTION vh_trash_ended()");
    txn.exec("ALTER TABLE vault_recovery_policy DROP COLUMN trash_keep_seconds, DROP COLUMN trash_max_bytes");
    for (const auto* c : {"held_since", "cause", "by_program", "blob_id", "emptied_at", "emptied_why", "remote_etag",
                          "trashed_by_name", "encryption_iv", "encrypted_with_key_version", "content_hash", "mime_type", "mode",
                          "owner_uid", "group_gid", "created_at", "modified_at", "created_by", "last_modified_by"})
        txn.exec(std::string("ALTER TABLE files_trashed DROP COLUMN ") + c + " CASCADE");
    txn.exec("DROP INDEX idx_files_trashed_vault_path");
    txn.exec("DELETE FROM schema_migrations WHERE filename = '209_trash_keeps.sql'");
}

}
