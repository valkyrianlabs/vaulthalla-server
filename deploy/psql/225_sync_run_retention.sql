-- sync.event_audit_max_entries limits the runs that succeeded, no longer all of them.
--
-- The newest entries were kept across all vaults, whatever became of them. Where vaults sync every minute that is under two days,
-- so a run that failed last week was gone. Runs that ended any other way (and those still open) now stay until
-- sync.event_audit_retention_days.
--
-- The newest success of each vault and bucket stays as long, too. Else an older failure would outlive the success that settled it,
-- and a vault that syncs rarely would read as stalled or failing beside one that syncs all the time.
--
-- Of the runs that ended another way, a vault keeps its newest sync.event_audit_max_entries: one whose every pass stalls (files that
-- wait for a decision) would otherwise add a row a minute for all its days. No vault's runs push out another's.
--
-- Replaces the function of 050 and deletes nothing itself. Safe to run again.
CREATE OR REPLACE FUNCTION vh.cleanup_sync_events(
    p_retention_days integer,
    p_max_entries integer,
    p_batch_size integer DEFAULT 5000,
    p_max_batches integer DEFAULT 200
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    v_cutoff_ts      timestamptz;
    v_deleted        integer;
    v_batches        integer := 0;
    v_keep_cutoff_ts timestamptz;
    v_newest         integer[];
    v_vault          integer;
BEGIN
    p_retention_days := GREATEST(COALESCE(p_retention_days, 7), 7);
    p_max_entries := GREATEST(COALESCE(p_max_entries, 1000), 1000);
    p_batch_size := GREATEST(COALESCE(p_batch_size, 1000), 1000);
    p_max_batches := GREATEST(COALESCE(p_max_batches, 1), 1);

    v_cutoff_ts := now() - make_interval(days => p_retention_days);

    -- 1) Every run past its days, in batches.
    LOOP
        EXIT WHEN v_batches >= p_max_batches;

        WITH doomed AS (
            SELECT ctid
            FROM sync_event
            WHERE timestamp_begin < v_cutoff_ts
            ORDER BY timestamp_begin ASC
            LIMIT p_batch_size
        )
        DELETE FROM sync_event se
        USING doomed
        WHERE se.ctid = doomed.ctid;

        GET DIAGNOSTICS v_deleted = ROW_COUNT;
        v_batches := v_batches + 1;

        EXIT WHEN v_deleted = 0;
    END LOOP;

    -- 2) Of the successful runs, those older than the newest p_max_entries of them, in batches.
    SELECT timestamp_begin
    INTO v_keep_cutoff_ts
    FROM sync_event
    WHERE status = 'success'
    ORDER BY timestamp_begin DESC
    OFFSET (p_max_entries - 1)
    LIMIT 1;

    IF v_keep_cutoff_ts IS NOT NULL THEN
        v_newest := ARRAY(
            SELECT DISTINCT ON (vault_id, remote_id) id
            FROM sync_event
            WHERE status = 'success'
            ORDER BY vault_id, remote_id, timestamp_begin DESC, id DESC
        );

        v_batches := 0;

        LOOP
            EXIT WHEN v_batches >= p_max_batches;

            WITH doomed AS (
                SELECT ctid
                FROM sync_event
                WHERE status = 'success'
                  AND timestamp_begin < v_keep_cutoff_ts
                  AND id <> ALL (v_newest)
                ORDER BY timestamp_begin ASC
                LIMIT p_batch_size
            )
            DELETE FROM sync_event se
            USING doomed
            WHERE se.ctid = doomed.ctid;

            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            v_batches := v_batches + 1;

            EXIT WHEN v_deleted = 0;
        END LOOP;
    END IF;

    -- 3) Of the runs that ended another way, each vault keeps its newest p_max_entries, in batches. Open runs are never taken.
    FOR v_vault IN
        SELECT vault_id
        FROM sync_event
        WHERE status NOT IN ('success', 'pending', 'running')
        GROUP BY vault_id
        HAVING count(*) > p_max_entries
    LOOP
        SELECT timestamp_begin
        INTO v_keep_cutoff_ts
        FROM sync_event
        WHERE vault_id = v_vault
          AND status NOT IN ('success', 'pending', 'running')
        ORDER BY timestamp_begin DESC
        OFFSET (p_max_entries - 1)
        LIMIT 1;

        v_batches := 0;

        LOOP
            EXIT WHEN v_batches >= p_max_batches;

            WITH doomed AS (
                SELECT ctid
                FROM sync_event
                WHERE vault_id = v_vault
                  AND status NOT IN ('success', 'pending', 'running')
                  AND timestamp_begin < v_keep_cutoff_ts
                ORDER BY timestamp_begin ASC
                LIMIT p_batch_size
            )
            DELETE FROM sync_event se
            USING doomed
            WHERE se.ctid = doomed.ctid;

            GET DIAGNOSTICS v_deleted = ROW_COUNT;
            v_batches := v_batches + 1;

            EXIT WHEN v_deleted = 0;
        END LOOP;
    END LOOP;
END;
$$;
