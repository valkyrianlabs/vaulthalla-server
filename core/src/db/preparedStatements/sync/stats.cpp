#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedSyncStats() const {
    conn_->prepare("sync_stats.config",
        R"SQL(
            SELECT
                s.id AS sync_id,
                s.enabled,
                s.interval,
                s.last_sync_at,
                s.last_success_at,
                rs.strategy AS configured_strategy,
                COALESCE(rs.conflict_policy, fs.conflict_policy) AS conflict_policy,
                rs.s3_budget_list_requests,
                rs.s3_budget_head_requests,
                rs.s3_budget_get_requests,
                rs.s3_budget_put_requests,
                rs.s3_budget_copy_requests,
                rs.s3_budget_delete_requests,
                rs.s3_budget_downloaded_bytes,
                rs.max_remote_index_age_seconds
            FROM sync s
            LEFT JOIN rsync rs ON rs.sync_id = s.id
            LEFT JOIN fsync fs ON fs.sync_id = s.id
            WHERE s.vault_id = $1
            LIMIT 1;
        )SQL"
    );

    conn_->prepare("sync_stats.latest_event",
        R"SQL(
            SELECT *
            FROM sync_event
            WHERE vault_id = $1
            ORDER BY timestamp_begin DESC, id DESC
            LIMIT 1;
        )SQL"
    );

    // Runs stored by older servers hold '' where there was no error (#698). A cancelled one's stall_reason says who ended it
    // (Event::closeInterrupted): no error.
    conn_->prepare("sync_stats.last_error",
        R"SQL(
            SELECT
                timestamp_begin,
                stall_reason,
                error_code,
                error_message
            FROM sync_event
            WHERE vault_id = $1
              AND status <> 'cancelled'
              AND (
                    status = 'error'
                    OR NULLIF(error_code, '') IS NOT NULL
                    OR NULLIF(error_message, '') IS NOT NULL
                    OR NULLIF(stall_reason, '') IS NOT NULL
                  )
            ORDER BY timestamp_begin DESC, id DESC
            LIMIT 1;
        )SQL"
    );

    // `stalled` is how a run ended, so it is not active. Counted are the runs that stalled since their bucket last had one that
    // succeeded or failed: none, once a later run did. One the server's stop cut short (cancelled) says nothing about it. Runs of a
    // bucket that is gone are the vault's own, and a paused bucket has no later run to wait for.
    conn_->prepare("sync_stats.active_summary",
        R"SQL(
            WITH settled AS (
                SELECT DISTINCT ON (remote_id) remote_id, timestamp_begin, id
                FROM sync_event
                WHERE vault_id = $1 AND status IN ('success', 'error')
                ORDER BY remote_id, timestamp_begin DESC, id DESC
            )
            SELECT
                COUNT(*) FILTER (WHERE status IN ('pending', 'running')) AS active_run_count,
                COUNT(*) FILTER (WHERE status = 'pending') AS pending_run_count,
                COUNT(*) FILTER (WHERE status = 'running') AS running_run_count,
                (
                    SELECT COUNT(*)
                    FROM sync_event s
                    WHERE s.vault_id = $1
                      AND s.status = 'stalled'
                      AND NOT EXISTS (SELECT 1 FROM vault_remote r WHERE r.id = s.remote_id AND r.state = 'paused')
                      AND NOT EXISTS (
                          SELECT 1
                          FROM settled
                          WHERE (s.remote_id IS NULL OR settled.remote_id = s.remote_id)
                            AND (settled.timestamp_begin, settled.id) > (s.timestamp_begin, s.id)
                      )
                ) AS stalled_run_count,
                EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - MIN(timestamp_begin) FILTER (
                    WHERE status IN ('pending', 'running')
                ))) AS oldest_active_age_seconds,
                EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - MAX(heartbeat_at) FILTER (
                    WHERE status IN ('pending', 'running')
                ))) AS latest_heartbeat_age_seconds
            FROM sync_event
            WHERE vault_id = $1;
        )SQL"
    );

    conn_->prepare("sync_stats.event_windows",
        R"SQL(
            SELECT
                COUNT(*) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                      AND (status = 'error' OR NULLIF(error_code, '') IS NOT NULL OR NULLIF(error_message, '') IS NOT NULL)
                ) AS error_count_24h,
                COUNT(*) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                      AND (status = 'error' OR NULLIF(error_code, '') IS NOT NULL OR NULLIF(error_message, '') IS NOT NULL)
                ) AS error_count_7d,
                COALESCE(SUM(num_failed_ops) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                ), 0) AS failed_ops_24h,
                COALESCE(SUM(num_failed_ops) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                ), 0) AS failed_ops_7d,
                COALESCE(SUM(retry_attempt) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                ), 0) AS retry_count_24h,
                COALESCE(SUM(retry_attempt) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                ), 0) AS retry_count_7d,
                COALESCE(SUM(bytes_up) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                ), 0) AS bytes_up_24h,
                COALESCE(SUM(bytes_down) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                ), 0) AS bytes_down_24h,
                COALESCE(SUM(bytes_up) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                ), 0) AS bytes_up_7d,
                COALESCE(SUM(bytes_down) FILTER (
                    WHERE timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                ), 0) AS bytes_down_7d
            FROM sync_event
            WHERE vault_id = $1;
        )SQL"
    );

    conn_->prepare("sync_stats.conflict_windows",
        R"SQL(
            SELECT
                COUNT(*) FILTER (
                    WHERE c.resolution = 'unresolved' OR c.resolved_at IS NULL
                ) AS conflict_count_open,
                COUNT(*) FILTER (
                    WHERE c.created_at >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
                ) AS conflict_count_24h,
                COUNT(*) FILTER (
                    WHERE c.created_at >= CURRENT_TIMESTAMP - INTERVAL '7 days'
                ) AS conflict_count_7d
            FROM sync_conflicts c
            WHERE c.vault_id = $1;
        )SQL"
    );

    conn_->prepare("sync_stats.throughput_24h",
        R"SQL(
            SELECT
                COALESCE(
                    SUM(t.size_bytes)::double precision
                    / GREATEST(SUM(t.duration_ms)::double precision / 1000.0, 1.0),
                    0.0
                ) AS avg_throughput_bytes_per_sec_24h,
                COALESCE(
                    MAX(
                        t.size_bytes::double precision
                        / GREATEST(t.duration_ms::double precision / 1000.0, 1.0)
                    ),
                    0.0
                ) AS peak_throughput_bytes_per_sec_24h
            FROM sync_throughput t
            JOIN sync_event e ON e.vault_id = t.vault_id AND e.run_uuid = t.run_uuid
            WHERE t.vault_id = $1
              AND e.timestamp_begin >= CURRENT_TIMESTAMP - INTERVAL '24 hours'
              AND t.metric_type IN ('upload', 'download')
              AND t.duration_ms > 0;
        )SQL"
    );
}
