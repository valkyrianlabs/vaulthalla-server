#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedShareTransfers() const {
    // Times as Unix seconds. The link's part only where it is asked for.
    const std::string columns =
        "t.id, t.share_id::text AS share_id, t.event, t.visitor, t.email, t.user_agent, t.entry_id, t.path, t.name, t.etag, "
        "t.size_bytes, t.sent, t.served, t.speed, t.state, t.reason, t.resumes, extract(epoch FROM t.started_at)::bigint AS started_at, "
        "extract(epoch FROM t.moved_at)::bigint AS moved_at, extract(epoch FROM t.ended_at)::bigint AS ended_at, t.notice, "
        "extract(epoch FROM t.noticed_at)::bigint AS noticed_at ";
    const std::string link = ", COALESCE(l.name, l.public_label, '') AS link_name, l.vault_id, l.target_type = 'package' AS package ";

    conn_->prepare("share_transfer_insert",
                   "INSERT INTO share_transfer (share_id, event, visitor, email, user_agent, entry_id, path, name, etag, size_bytes, "
                   "  started_at, moved_at) "
                   "VALUES ($1, $2, $3, $4, $5, (SELECT id FROM fs_entry WHERE id = $6), $7, $8, $9, $10, to_timestamp($11::bigint), "
                   "  to_timestamp($11::bigint)) RETURNING id");
    conn_->prepare("share_transfer_trim",
                   "DELETE FROM share_transfer WHERE id IN "
                   "(SELECT id FROM share_transfer WHERE share_id = $1 ORDER BY moved_at DESC, id DESC OFFSET $2)");
    conn_->prepare("share_transfer_save",
                   "UPDATE share_transfer SET visitor = $2, user_agent = $3, sent = $4, speed = $5, state = $6, reason = $7, resumes = $8, "
                   "moved_at = to_timestamp($9::bigint), ended_at = to_timestamp($10::bigint), served = $11 WHERE id = $1");
    conn_->prepare("share_transfer_candidates",
                   "SELECT " + columns + "FROM share_transfer t WHERE t.share_id = $1 AND t.etag = $2 AND t.path = $3 "
                   "AND (t.visitor = $4 OR (t.state <> 'complete' AND "
                   "     CASE WHEN $5::text IS NULL THEN t.email IS NULL AND t.user_agent IS NOT DISTINCT FROM $6::text "
                   "          ELSE t.email = $5 END)) "
                   "ORDER BY t.moved_at DESC, t.id DESC LIMIT 20");
    conn_->prepare("share_transfer_counts",
                   "SELECT share_id::text AS share_id, state, count(*) AS n FROM share_transfer WHERE share_id = ANY($1::uuid[]) "
                   "GROUP BY share_id, state");
    conn_->prepare("share_transfer_latest",
                   "SELECT DISTINCT ON (t.share_id) " + columns + "FROM share_transfer t WHERE t.share_id = ANY($1::uuid[]) "
                   "ORDER BY t.share_id, t.state <> 'running', t.moved_at DESC, t.id DESC");
    conn_->prepare("share_transfer_of_link",
                   "SELECT " + columns + link + "FROM share_transfer t JOIN share_link l ON l.id = t.share_id WHERE t.share_id = $1 "
                   "ORDER BY t.state <> 'running', t.moved_at DESC, t.id DESC LIMIT $2");
    conn_->prepare("share_transfer_interrupt_all",
                   "UPDATE share_transfer SET state = 'interrupted', reason = 'server_stopped', ended_at = moved_at WHERE state = 'running'");

    const std::string wanted =
        "l.notify AND (SELECT count(*) FROM share_transfer o WHERE o.share_id = t.share_id "
        "              AND o.noticed_at > now() - interval '1 day') < ";
    // A link that its maker ended is no news to them, nor is a download that the same person started over since.
    conn_->prepare("share_transfer_take_due",
                   "WITH due AS (SELECT t.id FROM share_transfer t JOIN share_link l ON l.id = t.share_id "
                   "  WHERE ((t.state = 'interrupted' AND t.notice IS NULL AND t.reason <> 'link_closed' AND t.ended_at <= to_timestamp($1::bigint) "
                   "          AND t.moved_at - t.started_at >= make_interval(secs => $2::int) AND l.revoked_at IS NULL "
                   "          AND l.disabled_at IS NULL "
                   "          AND NOT EXISTS (SELECT 1 FROM share_transfer n WHERE n.share_id = t.share_id AND n.path = t.path AND n.id > t.id "
                   "              AND n.email IS NOT DISTINCT FROM t.email "
                   "              AND (t.email IS NOT NULL OR n.user_agent IS NOT DISTINCT FROM t.user_agent))) "
                   "         OR (t.state = 'complete' AND t.notice IS DISTINCT FROM 'complete' AND t.ended_at > now() - interval '1 hour')) "
                   "  AND " + wanted + "$3::int ORDER BY t.id LIMIT 50) "
                   "UPDATE share_transfer t SET notice = t.state, noticed_at = now() FROM share_link l "
                   "WHERE t.id IN (SELECT id FROM due) AND l.id = t.share_id RETURNING " + columns + link);
    conn_->prepare("share_transfer_take_complete",
                   "UPDATE share_transfer t SET notice = 'complete', noticed_at = now() FROM share_link l "
                   "WHERE t.id = $1 AND l.id = t.share_id AND t.notice IS DISTINCT FROM 'complete' AND " + wanted +
                   "$2::int RETURNING " + columns + link);
    conn_->prepare("share_transfer_notices",
                   "SELECT " + columns + link + "FROM share_transfer t JOIN share_link l ON l.id = t.share_id "
                   "WHERE l.created_by = $1 AND t.noticed_at > to_timestamp($2::bigint) "
                   "AND l.vault_id NOT IN (SELECT id FROM vault WHERE deleted_at IS NOT NULL) "
                   "ORDER BY t.noticed_at, t.id LIMIT $3");

    // A share link's people are in share_validated_recipient; a package's only as addresses, which the caller hashes.
    conn_->prepare("share_transfer_email",
                   "SELECT r.email, encode(s.email_hash, 'hex') AS hash, array_to_string(p.emails, E'\\n') AS emails FROM share_session s "
                   "LEFT JOIN share_validated_recipient r ON r.share_id = s.share_id AND r.email_hash = s.email_hash "
                   "LEFT JOIN share_package p ON p.share_id = s.share_id "
                   "WHERE s.id = $1 AND s.email_hash IS NOT NULL AND s.verified_at IS NOT NULL");
    conn_->prepare("share_transfer_maker", "SELECT created_by FROM share_link WHERE id = $1");
}
