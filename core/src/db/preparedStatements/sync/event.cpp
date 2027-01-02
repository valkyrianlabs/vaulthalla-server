#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedSyncEvents() const {
    // ---------------------------------------
    // CREATE (DB generates run_uuid)
    // ---------------------------------------
    conn_->prepare("sync_event.create",
                   R"SQL(
            INSERT INTO sync_event
            (
                vault_id,
                timestamp_begin,
                status,
                trigger,
                retry_attempt,
                config_hash,
                remote_id,
                bucket
            )
            VALUES
            (
                $1,
                COALESCE($2, CURRENT_TIMESTAMP),
                COALESCE($3, 'running'),
                COALESCE($4, 'schedule'),
                COALESCE($5, 0),
                $6,
                (SELECT r.id FROM vault_remote r WHERE r.vault_id = $1 AND r.id = $7::int),
                (SELECT r.bucket FROM vault_remote r WHERE r.vault_id = $1 AND r.id = $7::int)
            )
            RETURNING id, run_uuid;
        )SQL"
    );

    // ---------------------------------------
    // UPSERT (deterministic by UUID)
    // The counters ($12-$33) are BIGINT columns. Each parameter is cast: COALESCE($n, 0) alone makes PostgreSQL infer
    // integer from the literal, and a pass that uploaded more than 2 GiB failed with "out of range for type integer".
    // ---------------------------------------
    conn_->prepare("sync_event.upsert",
                   R"SQL(
            INSERT INTO sync_event
            (
                vault_id,
                run_uuid,
                timestamp_begin,
                timestamp_end,
                status,
                trigger,
                retry_attempt,
                heartbeat_at,
                stall_reason,
                error_code,
                error_message,
                num_ops_total,
                num_failed_ops,
                num_conflicts,
                bytes_up,
                bytes_down,
                s3_list_requests,
                s3_head_requests,
                s3_get_requests,
                s3_put_requests,
                s3_copy_requests,
                s3_delete_requests,
                s3_downloaded_bytes,
                s3_estimated_list_requests,
                s3_estimated_head_requests,
                s3_estimated_get_requests,
                s3_estimated_put_requests,
                s3_estimated_copy_requests,
                s3_estimated_delete_requests,
                s3_estimated_body_download_bytes,
                s3_estimated_upload_bytes,
                s3_remote_index_objects,
                s3_archive_downloads_skipped,
                s3_estimated_cost,
                s3_estimated_cost_currency,
                s3_price_profile_id,
                s3_price_catalog_version,
                s3_price_confidence_level,
                s3_price_estimate_mode,
                s3_price_free_tier_policy,
                s3_price_free_tiers_applied,
                s3_price_unknowns,
                s3_price_breakdown,
                s3_budget_estimated_cost,
                s3_budget_estimated_cost_currency,
                s3_budget_estimate_mode,
                s3_budget_free_tier_policy,
                s3_budget_free_tiers_applied,
                divergence_detected,
                local_state_hash,
                remote_state_hash,
                config_hash,
                bucket_put_back,
                bucket_followed,
                bucket_held,
                failure,
                failed_operations
            )
            VALUES
            (
                $1,  -- vault_id
                $2,  -- run_uuid
                COALESCE($3, CURRENT_TIMESTAMP),
                $4,
                COALESCE($5, 'running'),
                COALESCE($6, 'schedule'),
                COALESCE($7, 0),
                $8,
                $9,
                $10,
                $11,
                COALESCE($12::bigint, 0),
                COALESCE($13::bigint, 0),
                COALESCE($14::bigint, 0),
                COALESCE($15::bigint, 0),
                COALESCE($16::bigint, 0),
                COALESCE($17::bigint, 0),
                COALESCE($18::bigint, 0),
                COALESCE($19::bigint, 0),
                COALESCE($20::bigint, 0),
                COALESCE($21::bigint, 0),
                COALESCE($22::bigint, 0),
                COALESCE($23::bigint, 0),
                COALESCE($24::bigint, 0),
                COALESCE($25::bigint, 0),
                COALESCE($26::bigint, 0),
                COALESCE($27::bigint, 0),
                COALESCE($28::bigint, 0),
                COALESCE($29::bigint, 0),
                COALESCE($30::bigint, 0),
                COALESCE($31::bigint, 0),
                COALESCE($32::bigint, 0),
                COALESCE($33::bigint, 0),
                $34,
                $35,
                $36,
                $37,
                $38,
                $39,
                $40,
                $41,
                $42::jsonb,
                $43::jsonb,
                $44,
                $45,
                $46,
                $47,
                $48,
                COALESCE($49, FALSE),
                $50,
                $51,
                $52,
                COALESCE($53::bigint, 0),
                COALESCE($54::bigint, 0),
                COALESCE($55::bigint, 0),
                $56::jsonb,
                $57::jsonb
            )
            ON CONFLICT (vault_id, run_uuid)
            DO UPDATE SET
                timestamp_begin      = EXCLUDED.timestamp_begin,
                timestamp_end        = EXCLUDED.timestamp_end,
                status               = EXCLUDED.status,
                trigger              = EXCLUDED.trigger,
                retry_attempt        = EXCLUDED.retry_attempt,
                heartbeat_at         = EXCLUDED.heartbeat_at,
                stall_reason         = EXCLUDED.stall_reason,
                error_code           = EXCLUDED.error_code,
                error_message        = EXCLUDED.error_message,
                num_ops_total        = EXCLUDED.num_ops_total,
                num_failed_ops       = EXCLUDED.num_failed_ops,
                num_conflicts        = EXCLUDED.num_conflicts,
                bytes_up             = EXCLUDED.bytes_up,
                bytes_down           = EXCLUDED.bytes_down,
                s3_list_requests     = EXCLUDED.s3_list_requests,
                s3_head_requests     = EXCLUDED.s3_head_requests,
                s3_get_requests      = EXCLUDED.s3_get_requests,
                s3_put_requests      = EXCLUDED.s3_put_requests,
                s3_copy_requests     = EXCLUDED.s3_copy_requests,
                s3_delete_requests   = EXCLUDED.s3_delete_requests,
                s3_downloaded_bytes  = EXCLUDED.s3_downloaded_bytes,
                s3_estimated_list_requests = EXCLUDED.s3_estimated_list_requests,
                s3_estimated_head_requests = EXCLUDED.s3_estimated_head_requests,
                s3_estimated_get_requests  = EXCLUDED.s3_estimated_get_requests,
                s3_estimated_put_requests  = EXCLUDED.s3_estimated_put_requests,
                s3_estimated_copy_requests = EXCLUDED.s3_estimated_copy_requests,
                s3_estimated_delete_requests = EXCLUDED.s3_estimated_delete_requests,
                s3_estimated_body_download_bytes = EXCLUDED.s3_estimated_body_download_bytes,
                s3_estimated_upload_bytes = EXCLUDED.s3_estimated_upload_bytes,
                s3_remote_index_objects = EXCLUDED.s3_remote_index_objects,
                s3_archive_downloads_skipped = EXCLUDED.s3_archive_downloads_skipped,
                s3_estimated_cost = EXCLUDED.s3_estimated_cost,
                s3_estimated_cost_currency = EXCLUDED.s3_estimated_cost_currency,
                s3_price_profile_id = EXCLUDED.s3_price_profile_id,
                s3_price_catalog_version = EXCLUDED.s3_price_catalog_version,
                s3_price_confidence_level = EXCLUDED.s3_price_confidence_level,
                s3_price_estimate_mode = EXCLUDED.s3_price_estimate_mode,
                s3_price_free_tier_policy = EXCLUDED.s3_price_free_tier_policy,
                s3_price_free_tiers_applied = EXCLUDED.s3_price_free_tiers_applied,
                s3_price_unknowns = EXCLUDED.s3_price_unknowns,
                s3_price_breakdown = EXCLUDED.s3_price_breakdown,
                s3_budget_estimated_cost = EXCLUDED.s3_budget_estimated_cost,
                s3_budget_estimated_cost_currency = EXCLUDED.s3_budget_estimated_cost_currency,
                s3_budget_estimate_mode = EXCLUDED.s3_budget_estimate_mode,
                s3_budget_free_tier_policy = EXCLUDED.s3_budget_free_tier_policy,
                s3_budget_free_tiers_applied = EXCLUDED.s3_budget_free_tiers_applied,
                divergence_detected  = EXCLUDED.divergence_detected,
                local_state_hash     = EXCLUDED.local_state_hash,
                remote_state_hash    = EXCLUDED.remote_state_hash,
                bucket_put_back      = EXCLUDED.bucket_put_back,
                bucket_followed       = EXCLUDED.bucket_followed,
                bucket_held          = EXCLUDED.bucket_held,
                failure              = EXCLUDED.failure,
                failed_operations    = EXCLUDED.failed_operations,
                config_hash          = EXCLUDED.config_hash
            RETURNING id, run_uuid;
        )SQL"
    );

    // ---------------------------------------
    // Vaults whose last $1 finished runs all failed
    // ---------------------------------------
    conn_->prepare("sync_event.vaults_failing",
        R"SQL(
            SELECT v.id, r.error, r.last_at, v.name, streak.runs, streak.since, r.failure
            FROM vault v
            JOIN sync s ON s.vault_id = v.id AND s.enabled
            CROSS JOIN LATERAL (
                SELECT count(*) AS runs, count(*) FILTER (WHERE last.status = 'error') AS failed,
                       (array_agg(last.error ORDER BY last.begun DESC, last.id DESC))[1] AS error,
                       (array_agg(last.failure ORDER BY last.begun DESC, last.id DESC))[1]::text AS failure,
                       EXTRACT(EPOCH FROM max(last.ended))::bigint AS last_at
                FROM (
                    SELECT e.status, e.id, e.timestamp_begin AS begun, e.timestamp_end AS ended,
                           COALESCE(NULLIF(e.error_message, ''), NULLIF(e.error_code, '')) AS error, e.failure
                    FROM sync_event e
                    WHERE e.vault_id = v.id AND e.status IN ('success', 'error')
                    ORDER BY e.timestamp_begin DESC, e.id DESC
                    LIMIT $1
                ) last
            ) r
            LEFT JOIN LATERAL (
                SELECT o.timestamp_begin AS begun, o.id FROM sync_event o WHERE o.vault_id = v.id AND o.status = 'success'
                ORDER BY o.timestamp_begin DESC, o.id DESC LIMIT 1
            ) ok ON TRUE
            CROSS JOIN LATERAL (
                SELECT count(*) AS runs, EXTRACT(EPOCH FROM min(e.timestamp_begin))::bigint AS since FROM sync_event e
                WHERE e.vault_id = v.id AND e.status = 'error' AND e.timestamp_begin >= COALESCE(ok.begun, '-infinity')
                  AND (e.timestamp_begin, e.id) > (COALESCE(ok.begun, '-infinity'), COALESCE(ok.id, 0))
            ) streak
            WHERE v.is_active AND v.deleted_at IS NULL AND ($2::integer IS NULL OR v.id = $2) AND r.runs = $1 AND r.failed = r.runs
            ORDER BY v.id
        )SQL"
    );

    conn_->prepare("sync_event.vaults_synced",
        R"SQL(
            SELECT v.id FROM vault v
            JOIN sync s ON s.vault_id = v.id AND s.enabled
            WHERE v.is_active AND v.deleted_at IS NULL AND ($1::integer IS NULL OR v.id = $1)
              AND EXISTS (SELECT 1 FROM sync_event e WHERE e.vault_id = v.id AND e.status = 'success')
            ORDER BY v.id
        )SQL"
    );

    // Per bucket: each has its own passes, and one that goes through says nothing about another. A vault without any has runs
    // without one; beside buckets such runs are those of one that is gone.
    conn_->prepare("sync_event.buckets_stalling",
        R"SQL(
            SELECT v.id, v.name, CASE WHEN b.several THEN b.name ELSE '' END, COALESCE(r.reason, ''), r.last_at,
                   streak.runs, streak.since, r.failure
            FROM vault v
            JOIN sync s ON s.vault_id = v.id AND s.enabled
            CROSS JOIN LATERAL (
                SELECT vr.id, vr.name, vr.state, count(*) OVER () > 1 AS several FROM vault_remote vr WHERE vr.vault_id = v.id
                UNION ALL
                SELECT NULL, '', 'active', FALSE WHERE NOT EXISTS (SELECT 1 FROM vault_remote vr WHERE vr.vault_id = v.id)
            ) b
            CROSS JOIN LATERAL (
                SELECT count(*) AS runs, count(*) FILTER (WHERE last.status = 'stalled') AS stalled,
                       (array_agg(last.stall_reason ORDER BY last.begun DESC, last.id DESC))[1] AS reason,
                       (array_agg(last.failure ORDER BY last.begun DESC, last.id DESC))[1]::text AS failure,
                       EXTRACT(EPOCH FROM max(last.ended))::bigint AS last_at
                FROM (
                    SELECT e.status, e.id, e.timestamp_begin AS begun, e.timestamp_end AS ended, e.stall_reason, e.failure
                    FROM sync_event e
                    WHERE e.vault_id = v.id AND e.remote_id IS NOT DISTINCT FROM b.id AND e.status IN ('success', 'error', 'stalled')
                    ORDER BY e.timestamp_begin DESC, e.id DESC
                    LIMIT $1
                ) last
            ) r
            LEFT JOIN LATERAL (
                SELECT o.timestamp_begin AS begun, o.id FROM sync_event o
                WHERE o.vault_id = v.id AND o.remote_id IS NOT DISTINCT FROM b.id AND o.status IN ('success', 'error')
                ORDER BY o.timestamp_begin DESC, o.id DESC LIMIT 1
            ) ok ON TRUE
            CROSS JOIN LATERAL (
                SELECT count(*) AS runs, EXTRACT(EPOCH FROM min(e.timestamp_begin))::bigint AS since FROM sync_event e
                WHERE e.vault_id = v.id AND e.remote_id IS NOT DISTINCT FROM b.id AND e.status = 'stalled'
                  AND e.timestamp_begin >= COALESCE(ok.begun, '-infinity')
                  AND (e.timestamp_begin, e.id) > (COALESCE(ok.begun, '-infinity'), COALESCE(ok.id, 0))
            ) streak
            WHERE v.is_active AND v.deleted_at IS NULL AND ($2::integer IS NULL OR v.id = $2) AND b.state IN ('active', 'filling') AND r.runs = $1 AND r.stalled = r.runs
            ORDER BY v.id, b.id
        )SQL"
    );

    // ---------------------------------------
    // READ by UUID
    // ---------------------------------------
    conn_->prepare("sync_event.read_by_uuid",
                   R"SQL(
            SELECT *
            FROM sync_event
            WHERE vault_id = $1
              AND run_uuid = $2;
        )SQL"
    );

    // ---------------------------------------
    // LIST runs for vault
    // ---------------------------------------
    conn_->prepare("sync_event.list_for_vault",
                   R"SQL(
            SELECT *
            FROM sync_event
            WHERE vault_id = $1
            ORDER BY timestamp_begin DESC
            LIMIT $2 OFFSET $3;
        )SQL"
    );

    // ---------------------------------------
    // TOUCH HEARTBEAT, with what the run did so far: one the server's stop cuts short keeps it
    // ---------------------------------------
    conn_->prepare("sync_event.touch_heartbeat",
                   R"SQL(
            UPDATE sync_event
            SET heartbeat_at   = COALESCE($3, CURRENT_TIMESTAMP),
                num_ops_total  = $4::bigint,
                num_failed_ops = $5::bigint,
                bytes_up       = $6::bigint,
                bytes_down     = $7::bigint,
                files_planned  = $8::bigint,
                bytes_planned  = $9::bigint
            WHERE vault_id = $1
              AND run_uuid = $2
            RETURNING id;
        )SQL"
    );

    // ---------------------------------------
    // FINISH RUN
    // ---------------------------------------
    conn_->prepare("sync_event.finish",
                   R"SQL(
            UPDATE sync_event
            SET
                timestamp_end = COALESCE($3, CURRENT_TIMESTAMP),
                status        = $4,
                stall_reason  = $5,
                error_code    = $6,
                error_message = $7
            WHERE vault_id = $1
              AND run_uuid = $2
            RETURNING id;
        )SQL"
    );

    // ---------------------------------------
    // UPDATE COUNTERS
    // ---------------------------------------
    conn_->prepare("sync_event.update_counters",
                   R"SQL(
            UPDATE sync_event
            SET
                num_ops_total  = $3,
                num_failed_ops = $4,
                num_conflicts  = $5,
                bytes_up       = $6,
                bytes_down     = $7
            WHERE vault_id = $1
              AND run_uuid = $2
            RETURNING id;
        )SQL"
    );

    // ---------------------------------------
    // DELETE RUN
    // ---------------------------------------
    conn_->prepare("sync_event.delete",
                   R"SQL(
            DELETE FROM sync_event
            WHERE vault_id = $1
              AND run_uuid = $2
            RETURNING id;
        )SQL"
    );


    // ---------------------------------------
    // CLEANUP EVENTS
    // ---------------------------------------
    conn_->prepare("sync_event.cleanup", "SELECT vh.cleanup_sync_events($1, $2, $3, $4);");
}
