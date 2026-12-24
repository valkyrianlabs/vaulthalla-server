#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedSharePackages() const {
    const std::string columns =
        "SELECT l.*, p.recipient, p.sender, p.message, array_to_string(p.emails, E'\\n') AS emails, p.packed_by, p.packed_at, "
        "p.published_at, p.last_download_at, p.front_node_id, u.name AS owner_name FROM share_package p JOIN share_link l ON l.id = p.share_id "
        "LEFT JOIN users u ON u.id = l.created_by "
        "WHERE l.vault_id NOT IN (SELECT id FROM vault WHERE deleted_at IS NOT NULL) ";  // as share links (#162)
    conn_->prepare("share_package_get", columns + "AND p.share_id = $1");
    conn_->prepare("share_package_lock", "SELECT 1 FROM share_link WHERE id = $1 FOR UPDATE");
    conn_->prepare("share_package_list",
                   columns + "AND (l.created_by = $1 OR l.vault_id = ANY($2::int[])) ORDER BY l.created_at DESC, l.id");

    conn_->prepare("share_package_insert",
                   "INSERT INTO share_package (share_id, recipient, sender, message, emails, packed_by, published_at, front_node_id) "
                   "VALUES ($1, $2, $3, $4, string_to_array($5, E'\\n'), $6, "
                   "        CASE WHEN $7::boolean THEN CURRENT_TIMESTAMP END, $8)");
    conn_->prepare("share_package_update",
                   "UPDATE share_package SET recipient = $2, sender = $3, message = $4, emails = string_to_array($5, E'\\n'), "
                   "published_at = CASE WHEN $6::boolean THEN COALESCE(published_at, CURRENT_TIMESTAMP) END, front_node_id = $7 "
                   "WHERE share_id = $1");
    conn_->prepare("share_package_packed",
                   "UPDATE share_package SET packed_by = $2, packed_at = CURRENT_TIMESTAMP WHERE share_id = $1");
    conn_->prepare("share_package_delete", "DELETE FROM share_link WHERE id = $1 AND target_type = 'package'");

    conn_->prepare("share_package_picks",
                   "SELECT entry_id, included, folder_id, path FROM share_package_pick WHERE share_id = $1 ORDER BY position");
    conn_->prepare("share_package_picks_clear", "DELETE FROM share_package_pick WHERE share_id = $1");
    // An entry deleted since it was looked up leaves its row as if it had been deleted afterwards.
    conn_->prepare("share_package_picks_insert",
                   "INSERT INTO share_package_pick (share_id, position, entry_id, included, folder_id, path) "
                   "SELECT $1, m.i, e.id, m.n, e.parent_id, COALESCE(e.path, '') "
                   "FROM jsonb_to_recordset($2::jsonb) AS m(i int, e int, n boolean) LEFT JOIN fs_entry e ON e.id = m.e");

    conn_->prepare("share_package_members",
                   "SELECT entry_id, directory, path, modified, source, rewritten_at IS NOT NULL AS rewritten "
                   "FROM share_package_member WHERE share_id = $1 ORDER BY position");
    conn_->prepare("share_package_members_clear", "DELETE FROM share_package_member WHERE share_id = $1");
    conn_->prepare("share_package_members_insert",
                   "INSERT INTO share_package_member (share_id, position, entry_id, directory, path, modified, source) "
                   "SELECT $1, m.i, e.id, m.d, m.p, m.t, COALESCE(e.path, '') "
                   "FROM jsonb_to_recordset($2::jsonb) AS m(i int, e int, d boolean, p text, t bigint) "
                   "LEFT JOIN fs_entry e ON e.id = m.e");

    // What lies at the top of each package, and what it holds by now. `mark` is another one whenever one of its entries was
    // deleted, moved, renamed or written.
    conn_->prepare("share_package_items",
                   "SELECT m.share_id, split_part(m.path, '/', 1) AS name, bool_or(m.directory) AS directory, "
                   "       COUNT(f.fs_entry_id) AS files, COALESCE(SUM(f.size_bytes), 0)::bigint AS size_bytes, "
                   "       concat_ws(' ', COUNT(e.id), MAX(e.updated_at), COUNT(m.rewritten_at)) AS mark "
                   "FROM share_package_member m LEFT JOIN files f ON f.fs_entry_id = m.entry_id AND NOT m.directory "
                   "LEFT JOIN fs_entry e ON e.id = m.entry_id "
                   "WHERE m.share_id = ANY($1::uuid[]) GROUP BY m.share_id, 2 ORDER BY m.share_id, MIN(m.position)");

    // What takes the place of a packed file is new content for it.
    for (const auto& [table, also] : {std::pair<std::string, std::string>{"pick", ""}, {"member", ", rewritten_at = CURRENT_TIMESTAMP"}})
        conn_->prepare("share_package_" + table + "_pass",
                       "UPDATE share_package_" + table + " t SET entry_id = $2" + also + " WHERE t.entry_id = $1 AND NOT EXISTS "
                       "(SELECT 1 FROM share_package_" + table + " o WHERE o.share_id = t.share_id AND o.entry_id = $2)");
}
