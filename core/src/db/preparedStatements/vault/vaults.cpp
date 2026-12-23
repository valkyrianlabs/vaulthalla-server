#include "db/DBConnection.hpp"
#include "db/query/vault/Remote.hpp"

void vh::db::Connection::initPreparedVaults() const {
    conn_->prepare("upsert_vault",
                   R"(INSERT INTO vault (name, type, description, owner_id, mount_point, quota, is_active, slug, fuse_name, uid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       RETURNING id, uid)");

    // storage_layout comes from Vault::upsertVault (resolved from encrypt_upstream and the stored layout under this
    // transaction's row lock), never from a request; s3_storage_layout_check backs it.
    conn_->prepare("upsert_s3_vault",
                   "INSERT INTO s3 (vault_id, encrypt_upstream, storage_layout) VALUES ($1, $2, $3) "
                   "ON CONFLICT (vault_id) DO UPDATE SET encrypt_upstream = EXCLUDED.encrypt_upstream, "
                   "storage_layout = EXCLUDED.storage_layout");

    // db::query::vault::Remote::update.
    conn_->prepare("update_vault_remote",
                   "UPDATE vault_remote SET api_key_id = $3, bucket = $4, storage_tier_id = $5, "
                   // A new bucket or key is another bucket's capability: both probe columns go, and the next use
                   // probes it (design/encryption/06-publish-without-preconditions.md §7, migration 136).
                   "manifest_publish = CASE WHEN bucket = $4 AND api_key_id = $3 THEN manifest_publish END, "
                   "bucket_probe = CASE WHEN bucket = $4 AND api_key_id = $3 THEN bucket_probe END "
                   "WHERE vault_id = $1 AND id = $2");

    conn_->prepare("vault_root_exists",
                   "SELECT EXISTS(SELECT 1 FROM fs_entry WHERE vault_id = $1 AND path = '/') AS exists");

    conn_->prepare("get_vault",
                   std::string(query::vault::kSelectVault) +
                   "WHERE v.id = $1 AND v.deleted_at IS NULL");

    conn_->prepare("get_vault_by_name_and_owner",
                   std::string(query::vault::kSelectVault) +
                   "WHERE v.name = $1 AND v.owner_id = $2 AND v.deleted_at IS NULL");

    conn_->prepare("get_vault_owners_name",
                   "SELECT u.name FROM users u "
                   "JOIN vault v ON u.id = v.owner_id "
                   "WHERE v.id = $1");

    conn_->prepare("get_vault_owner_id", "SELECT owner_id FROM vault WHERE id = $1");

    conn_->prepare("get_max_vault_id", "SELECT MAX(id) FROM vault");

    conn_->prepare("get_vault_root_dir_id_by_vault_id", "SELECT id FROM fs_entry WHERE vault_id = $1 AND path = '/'");

    // Counts deleted vaults too: a deleted vault's name stays reserved until it is purged (#162).
    conn_->prepare("vault_exists", "SELECT EXISTS(SELECT 1 FROM vault WHERE name = $1 AND owner_id = $2) AS exists");

    conn_->prepare("is_s3_vault", "SELECT EXISTS(SELECT 1 FROM s3 WHERE vault_id = $1) AS is_s3");

    conn_->prepare("get_vault_mount_point", "SELECT mount_point FROM vault WHERE id = $1");
}
