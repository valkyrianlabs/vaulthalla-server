#include "db/DBConnection.hpp"

#include <string>

// Lockbox rows (migration 175; design/core/lockbox.md). Times leave as Unix seconds; every transition is a
// compare-and-set on `state`.
void vh::db::Connection::initPreparedLockbox() const {
    const std::string cols = R"SQL(
        id::text AS id, owner_id, title, template, template_sha256, token_lookup_id::text AS token_lookup_id,
        token_hash, opener_kind, opener_device_id, opener_wrap, opener_key_sha256, state,
        EXTRACT(EPOCH FROM created_at)::bigint   AS created_at,
        EXTRACT(EPOCH FROM expires_at)::bigint   AS expires_at,
        EXTRACT(EPOCH FROM sealed_at)::bigint    AS sealed_at,
        EXTRACT(EPOCH FROM sealed_until)::bigint AS sealed_until,
        EXTRACT(EPOCH FROM closed_at)::bigint    AS closed_at,
        submitter_address, submitter_user_agent
    )SQL";

    conn_->prepare("lockbox_insert", R"SQL(
        INSERT INTO lockbox (owner_id, title, template, template_sha256, token_lookup_id, token_hash, opener_kind,
                             opener_device_id, opener_wrap, opener_key_sha256, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5::uuid, $6, $7, $8, $9, $10, to_timestamp($11), to_timestamp($12))
        RETURNING )SQL" + cols);

    conn_->prepare("lockbox_get", "SELECT " + cols + " FROM lockbox WHERE id = $1::uuid");
    conn_->prepare("lockbox_get_by_lookup_id", "SELECT " + cols + " FROM lockbox WHERE token_lookup_id = $1::uuid");
    conn_->prepare("lockbox_list_for_owner",
                   "SELECT " + cols + " FROM lockbox WHERE owner_id = $1 ORDER BY created_at DESC, id");
    conn_->prepare("lockbox_list_all", "SELECT " + cols + " FROM lockbox ORDER BY created_at DESC, id");
    conn_->prepare("lockbox_count_live",
                   "SELECT COUNT(*) FROM lockbox WHERE owner_id = $1 AND state IN ('open', 'sealed')");

    // The one atomic open → sealed (design "Lifecycle on the node").
    conn_->prepare("lockbox_seal", R"SQL(
        UPDATE lockbox
        SET state = 'sealed', sealed_at = to_timestamp($2), sealed_until = to_timestamp($3),
            submitter_address = $4, submitter_user_agent = $5
        WHERE id = $1::uuid AND state = 'open' AND expires_at > to_timestamp($2)
        RETURNING )SQL" + cols);

    conn_->prepare("lockbox_transition", R"SQL(
        UPDATE lockbox
        SET state = $3,
            closed_at = CASE WHEN $3 IN ('open', 'sealed') THEN NULL ELSE to_timestamp($4) END
        WHERE id = $1::uuid AND state = ANY($2::text[])
        RETURNING )SQL" + cols);

    conn_->prepare("lockbox_expire_due", R"SQL(
        UPDATE lockbox
        SET state = 'expired', closed_at = to_timestamp($1)
        WHERE (state = 'open' AND expires_at <= to_timestamp($1))
           OR (state = 'sealed' AND sealed_until <= to_timestamp($1))
        RETURNING )SQL" + cols);

    conn_->prepare("lockbox_mark_sealed_lost", R"SQL(
        UPDATE lockbox SET state = 'lost', closed_at = to_timestamp($1) WHERE state = 'sealed'
        RETURNING )SQL" + cols);

    conn_->prepare("lockbox_delete_terminal",
                   "DELETE FROM lockbox WHERE id = $1::uuid AND state NOT IN ('open', 'sealed') RETURNING id");
}
