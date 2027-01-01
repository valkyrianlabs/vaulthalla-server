#include "db/DBConnection.hpp"

void vh::db::Connection::initPreparedDbStats() const {
    conn_->prepare("db_stats.summary",
        R"SQL(
            SELECT
                current_database() AS database_name,
                pg_database_size(current_database()) AS db_size_bytes,
                (SELECT setting::bigint FROM pg_settings WHERE name = 'max_connections') AS connections_max,
                EXTRACT(EPOCH FROM clock_timestamp())::bigint AS sampled_at,
                COALESCE(d.blks_hit, 0) AS blks_hit,
                COALESCE(d.blks_read, 0) AS blks_read,
                COALESCE(d.deadlocks, 0) AS deadlocks,
                COALESCE(d.temp_bytes, 0) AS temp_bytes,
                (
                    SELECT EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - MIN(xact_start)))::bigint
                    FROM pg_stat_activity
                    WHERE datname = current_database()
                      AND xact_start IS NOT NULL
                      AND pid <> pg_backend_pid()
                ) AS oldest_transaction_age_seconds
            FROM (SELECT current_database() AS name) here
            LEFT JOIN pg_stat_database d ON d.datname = here.name;
        )SQL"
    );

    // The counters of the last day, from the system.db snapshots (SnapshotService). Older servers stored no
    // block counters.
    conn_->prepare("db_stats.counter_history",
        R"SQL(
            SELECT EXTRACT(EPOCH FROM created_at)::bigint AS sampled_at,
                   (payload->>'deadlocks')::bigint AS deadlocks,
                   (payload->>'temp_bytes')::bigint AS temp_bytes,
                   (payload->>'blks_hit')::bigint AS blks_hit,
                   (payload->>'blks_read')::bigint AS blks_read
            FROM stats_snapshot
            WHERE scope = 'system'
              AND snapshot_type = 'system.db'
              AND created_at >= CURRENT_TIMESTAMP - INTERVAL '26 hours'
              AND payload->>'connected' = 'true'
              AND payload->>'deadlocks' IS NOT NULL
              AND payload->>'temp_bytes' IS NOT NULL
            ORDER BY created_at;
        )SQL"
    );

    conn_->prepare("db_stats.connections",
        R"SQL(
            SELECT COALESCE(state, 'unknown') AS state, COUNT(*) AS count
            FROM pg_stat_activity
            WHERE datname = current_database()
            GROUP BY COALESCE(state, 'unknown');
        )SQL"
    );

    conn_->prepare("db_stats.pg_stat_statements_enabled",
        R"SQL(
            SELECT EXISTS (
                SELECT 1
                FROM pg_extension
                WHERE extname = 'pg_stat_statements'
            ) AS enabled;
        )SQL"
    );

    conn_->prepare("db_stats.largest_tables",
        R"SQL(
            SELECT
                (schemaname || '.' || relname) AS table_name,
                pg_total_relation_size(relid) AS total_bytes,
                pg_relation_size(relid) AS table_bytes,
                (pg_total_relation_size(relid) - pg_relation_size(relid)) AS index_bytes,
                GREATEST(n_live_tup, 0)::bigint AS row_estimate
            FROM pg_stat_user_tables
            ORDER BY pg_total_relation_size(relid) DESC
            LIMIT 8;
        )SQL"
    );
}
