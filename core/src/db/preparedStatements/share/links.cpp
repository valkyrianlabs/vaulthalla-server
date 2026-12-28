#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedShareLinks() const {
    conn_->prepare("share_link_insert", R"SQL(
        INSERT INTO share_link (
            token_lookup_id, token_hash, created_by, vault_id, root_entry_id, root_path,
            target_type, link_type, access_mode, allowed_ops, name, public_label, description,
            expires_at, max_downloads, max_upload_files, max_upload_size_bytes, max_upload_total_bytes,
            duplicate_policy, allowed_mime_types, blocked_mime_types, allowed_extensions, blocked_extensions, metadata, via_node_id, notify, address
        )
        VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, $10, $11, $12, $13,
            $14, $15, $16, $17, $18,
            $19, $20, $21, $22, $23, $24::jsonb, $25, $26, $27
        )
        RETURNING *
    )SQL");

    // A deleted vault's links vanish with it (#162): they resolve and list again if the vault is restored. Packages have a
    // list of their own (packages.cpp).
    constexpr auto live = " AND vault_id NOT IN (SELECT id FROM vault WHERE deleted_at IS NOT NULL)";
    conn_->prepare("share_link_get", std::string("SELECT * FROM share_link WHERE id = $1") + live);
    conn_->prepare("share_link_get_by_lookup_id", std::string("SELECT * FROM share_link WHERE token_lookup_id = $1") + live);
    conn_->prepare("share_link_list_for_user", std::string("SELECT * FROM share_link WHERE target_type <> 'package' AND created_by = $1") + live +
                                                   " ORDER BY created_at DESC LIMIT $2 OFFSET $3");
    conn_->prepare("share_link_list_for_vault", std::string("SELECT * FROM share_link WHERE target_type <> 'package' AND vault_id = $1") + live +
                                                    " ORDER BY created_at DESC LIMIT $2 OFFSET $3");
    conn_->prepare("share_link_list_for_target", std::string("SELECT * FROM share_link WHERE target_type <> 'package' AND root_entry_id = $1") + live +
                                                     " ORDER BY created_at DESC LIMIT $2 OFFSET $3");

    conn_->prepare("share_link_update", R"SQL(
        UPDATE share_link
        SET updated_by = $2,
            target_type = $3,
            link_type = $4,
            access_mode = $5,
            allowed_ops = $6,
            name = $7,
            public_label = $8,
            description = $9,
            expires_at = $10,
            disabled_at = $11,
            max_downloads = $12,
            max_upload_files = $13,
            max_upload_size_bytes = $14,
            max_upload_total_bytes = $15,
            duplicate_policy = $16,
            allowed_mime_types = $17,
            blocked_mime_types = $18,
            allowed_extensions = $19,
            blocked_extensions = $20,
            metadata = $21::jsonb,
            via_node_id = $22,
            notify = $23,
            address = $24
        WHERE id = $1
        RETURNING *
    )SQL");

    conn_->prepare("share_link_revoke", "UPDATE share_link SET revoked_at = CURRENT_TIMESTAMP, revoked_by = $2 WHERE id = $1 RETURNING id");
    conn_->prepare("share_link_rotate_token", "UPDATE share_link SET token_lookup_id = $2, token_hash = $3, updated_by = $4 WHERE id = $1 RETURNING id");
    conn_->prepare("share_link_touch_access", "UPDATE share_link SET last_accessed_at = CURRENT_TIMESTAMP, access_count = access_count + 1 WHERE id = $1 RETURNING id");
    conn_->prepare("share_link_increment_download", "UPDATE share_link SET download_count = download_count + 1 WHERE id = $1 RETURNING id");
    // Atomic check-and-count: concurrent downloads cannot overshoot max_downloads.
    conn_->prepare("share_link_consume_download",
                   "WITH counted AS (UPDATE share_link SET download_count = download_count + 1 "
                   "WHERE id = $1 AND (max_downloads IS NULL OR download_count < max_downloads) RETURNING id), "
                   "package AS (UPDATE share_package SET last_download_at = CURRENT_TIMESTAMP "
                   "WHERE share_id IN (SELECT id FROM counted)) SELECT id FROM counted");
    conn_->prepare("share_link_increment_upload", "UPDATE share_link SET upload_count = upload_count + 1 WHERE id = $1 RETURNING id");
}
