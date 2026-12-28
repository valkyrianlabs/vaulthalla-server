#pragma once

#include <pqxx/pqxx>

#include <string>
#include <utility>

namespace vh::test {

// Without migration 215: `sync` is a strategy of its own.
inline void undoSharedVaults(pqxx::work& txn) {
    txn.exec("ALTER TABLE files_trashed DROP COLUMN elsewhere");
    txn.exec("ALTER TABLE remote_manifest_state DROP COLUMN joined_at");
    for (const auto& [table, column] : {std::pair<std::string, std::string>{"rsync", "strategy"},
                                        {"s3_gateway_upstream_profile", "sync_strategy"}}) {
        const auto name = table + "_" + column + "_check";
        txn.exec("ALTER TABLE " + table + " DROP CONSTRAINT " + name);
        txn.exec("ALTER TABLE " + table + " ADD CONSTRAINT " + name + " CHECK (" + column +
                 " IN ('cache', 'sync', 'mirror', 'hybrid'))");
    }
    txn.exec("DELETE FROM schema_migrations WHERE filename = '215_shared_vaults.sql'");
}

// The schema as 1.43.0 leaves it, as far as the trash goes: without migrations 209, 210, 214, 215 and 216, so that applying the directory
// runs them.
inline void undoTrashKeeps(pqxx::work& txn) {
    txn.exec("DROP TABLE outside_change, outside_event CASCADE");
    txn.exec("ALTER TABLE files_trashed DROP COLUMN outside");
    txn.exec("DELETE FROM schema_migrations WHERE filename = '214_outside_changes.sql'");
    txn.exec("DROP TABLE replace_unasked");
    txn.exec("DELETE FROM schema_migrations WHERE filename = '216_replace_unasked.sql'");
    undoSharedVaults(txn);
    txn.exec("DROP TABLE content_facts");
    txn.exec("ALTER TABLE users DROP COLUMN ask_before_replace");
    txn.exec("ALTER TABLE upload_session_file DROP COLUMN source_modified_at, DROP COLUMN confirmed");
    txn.exec("ALTER TABLE files_trashed DROP COLUMN content_of CASCADE");
    txn.exec("DELETE FROM schema_migrations WHERE filename = '210_replaced_files.sql'");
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
