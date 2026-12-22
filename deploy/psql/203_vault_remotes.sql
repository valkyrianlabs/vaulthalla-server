-- Remotes: one row per bucket of a vault (design/storage/several-buckets.md, section 2).
--
-- vault_remote takes what s3 said about the bucket: api_key_id, bucket, storage_tier_id, manifest_publish and
-- bucket_probe. s3 keeps what is true of the vault whatever its buckets are: encrypt_upstream and storage_layout.
--
-- The tables that describe one bucket get a remote_id beside their vault_id, and their keys change from the vault to the
-- remote. Everything recorded for a vault with a bucket belongs to that bucket. Two kinds:
--   * NOT NULL, gone with the remote: remote_object_index, remote_manifest_{state,root,gc,base,pending},
--     sync_file_baseline, vault_remote_access, directory_storage_tier. A row of a vault that has no bucket any more
--     describes nothing (a detach before this migration left remote_manifest_pending behind) and is removed.
--   * nullable, kept as the vault's history when a remote goes: upstream_object_version (a retired key is still needed
--     while a version sealed under it exists), vault_upstream_usage_daily and sync_event. NULL: work without a remote
--     (an attach before its cutover, a local vault's pass), or a remote the vault no longer has.
-- vault_key_envelope stays per vault: the same bytes go to every bucket.
--
-- A vault has at most one remote for now: vault_remote_one_per_vault, an index of its own so that it can be dropped alone.
--
-- Runs once, in the deployer's transaction. No bucket is contacted and no object changes: every manifest chain goes on
-- from the root, epoch and pending publish it had. The rows are counted before and after, and a difference undoes the
-- upgrade. There is no way back but a database dump taken before it.

CREATE TABLE vault_remote
(
    id               SERIAL PRIMARY KEY,
    vault_id         INTEGER NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    api_key_id       INTEGER NOT NULL REFERENCES api_keys (id) ON DELETE RESTRICT,
    bucket           TEXT NOT NULL,
    storage_tier_id  TEXT DEFAULT NULL,
    manifest_publish TEXT DEFAULT NULL,
    bucket_probe     JSONB DEFAULT NULL,
    UNIQUE (api_key_id, bucket),
    UNIQUE (vault_id, id),
    CONSTRAINT vault_remote_manifest_publish_check
        CHECK (manifest_publish IS NULL OR (manifest_publish IN ('conditional', 'version_log')
                                            AND bucket_probe IS NOT NULL))
);

CREATE UNIQUE INDEX vault_remote_one_per_vault ON vault_remote (vault_id);

CREATE TRIGGER vh_opaque_vault_backstop BEFORE INSERT OR UPDATE OF vault_id ON vault_remote
    FOR EACH ROW EXECUTE FUNCTION vh_opaque_vault_backstop('vault_id');

INSERT INTO vault_remote (vault_id, api_key_id, bucket, storage_tier_id, manifest_publish, bucket_probe)
SELECT vault_id, api_key_id, bucket, storage_tier_id, manifest_publish, bucket_probe FROM s3 ORDER BY vault_id;

-- What must be there afterwards. A table that goes with its remote keeps the rows of the vaults that have one.
CREATE TEMP TABLE vault_remote_migration_count ON COMMIT DROP AS
SELECT 'vault_remote' AS tbl, count(*) AS n FROM s3
UNION ALL SELECT 'remote_object_index', count(*) FROM remote_object_index WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'remote_manifest_state', count(*) FROM remote_manifest_state WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'remote_manifest_root', count(*) FROM remote_manifest_root WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'remote_manifest_gc', count(*) FROM remote_manifest_gc WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'remote_manifest_base', count(*) FROM remote_manifest_base WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'remote_manifest_pending', count(*) FROM remote_manifest_pending
    WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'sync_file_baseline', count(*) FROM sync_file_baseline WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'vault_remote_access', count(*) FROM vault_remote_access WHERE vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'directory_storage_tier', count(*) FROM directory_storage_tier t JOIN fs_entry e ON e.id = t.directory_id
    WHERE e.vault_id IN (SELECT vault_id FROM s3)
UNION ALL SELECT 'upstream_object_version', count(*) FROM upstream_object_version
UNION ALL SELECT 'vault_upstream_usage_daily', count(*) FROM vault_upstream_usage_daily
UNION ALL SELECT 'sync_event', count(*) FROM sync_event;

-- ---- the remote of every row
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['remote_object_index', 'remote_manifest_state', 'remote_manifest_root', 'remote_manifest_gc',
                             'remote_manifest_base', 'remote_manifest_pending', 'sync_file_baseline',
                             'vault_remote_access']
    LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN remote_id INTEGER', t);
        EXECUTE format('UPDATE %I t SET remote_id = r.id FROM vault_remote r WHERE r.vault_id = t.vault_id', t);
        EXECUTE format('DELETE FROM %I WHERE remote_id IS NULL', t);
        EXECUTE format('ALTER TABLE %I ALTER COLUMN remote_id SET NOT NULL', t);
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I FOREIGN KEY (vault_id, remote_id) '
                       'REFERENCES vault_remote (vault_id, id) ON DELETE CASCADE', t, t || '_remote_fkey');
    END LOOP;

    -- History: no delete action, so a remote can't go while rows still name it. Whoever removes one hands them to the
    -- vault first (db::query::vault::Remote::remove). Deleting the vault takes everything, as before.
    FOREACH t IN ARRAY ARRAY['upstream_object_version', 'vault_upstream_usage_daily', 'sync_event']
    LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN remote_id INTEGER', t);
        EXECUTE format('UPDATE %I t SET remote_id = r.id FROM vault_remote r WHERE r.vault_id = t.vault_id', t);
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I FOREIGN KEY (vault_id, remote_id) '
                       'REFERENCES vault_remote (vault_id, id)', t, t || '_remote_fkey');
    END LOOP;
END $$;

-- A directory's tier has no vault_id (the directory names the vault), so its key is the remote alone.
ALTER TABLE directory_storage_tier ADD COLUMN remote_id INTEGER REFERENCES vault_remote (id) ON DELETE CASCADE;
UPDATE directory_storage_tier t SET remote_id = r.id
FROM fs_entry e JOIN vault_remote r ON r.vault_id = e.vault_id WHERE e.id = t.directory_id;
DELETE FROM directory_storage_tier WHERE remote_id IS NULL;
ALTER TABLE directory_storage_tier ALTER COLUMN remote_id SET NOT NULL;

-- ---- keys by remote
ALTER TABLE remote_object_index DROP CONSTRAINT remote_object_index_vault_id_object_key_key,
    ADD CONSTRAINT remote_object_index_remote_key UNIQUE (remote_id, object_key);
ALTER TABLE remote_manifest_state DROP CONSTRAINT remote_manifest_state_pkey, ADD PRIMARY KEY (remote_id, manifest_key);
ALTER TABLE remote_manifest_root DROP CONSTRAINT remote_manifest_root_pkey, ADD PRIMARY KEY (remote_id, epoch);
ALTER TABLE remote_manifest_gc DROP CONSTRAINT remote_manifest_gc_pkey, ADD PRIMARY KEY (remote_id, sid);
ALTER TABLE remote_manifest_base DROP CONSTRAINT remote_manifest_base_pkey, ADD PRIMARY KEY (remote_id, sid);
ALTER TABLE remote_manifest_pending DROP CONSTRAINT remote_manifest_pending_pkey, ADD PRIMARY KEY (remote_id, root_sha256);
ALTER TABLE sync_file_baseline DROP CONSTRAINT sync_file_baseline_pkey, ADD PRIMARY KEY (file_id, remote_id);
ALTER TABLE vault_remote_access DROP CONSTRAINT vault_remote_access_pkey, ADD PRIMARY KEY (remote_id);
ALTER TABLE directory_storage_tier DROP CONSTRAINT directory_storage_tier_pkey, ADD PRIMARY KEY (directory_id, remote_id);
ALTER TABLE upstream_object_version DROP CONSTRAINT upstream_object_version_vault_id_object_key_version_id_key,
    ADD CONSTRAINT upstream_object_version_remote_key UNIQUE (remote_id, object_key, version_id);
-- One row per day and remote, and one for what no longer has a remote (NULLs would not conflict).
ALTER TABLE vault_upstream_usage_daily DROP CONSTRAINT vault_upstream_usage_daily_pkey;
CREATE UNIQUE INDEX vault_upstream_usage_daily_key ON vault_upstream_usage_daily (vault_id, COALESCE(remote_id, 0), day);

-- The version lookups are per remote; "is this key version still used?" (idx_upstream_object_version_key_version) stays
-- a question about the vault.
DROP INDEX IF EXISTS idx_upstream_object_version_key;
CREATE INDEX idx_upstream_object_version_key
    ON upstream_object_version (remote_id, object_key text_pattern_ops, last_modified DESC);
DROP INDEX IF EXISTS idx_upstream_object_version_noncurrent;
CREATE INDEX idx_upstream_object_version_noncurrent
    ON upstream_object_version (remote_id, became_noncurrent_at) WHERE gone_at IS NULL AND NOT is_latest;

-- ---- the check
DO $$
DECLARE
    c RECORD;
    n BIGINT;
BEGIN
    FOR c IN SELECT tbl, vault_remote_migration_count.n AS expected FROM vault_remote_migration_count LOOP
        EXECUTE format('SELECT count(*) FROM %I', c.tbl) INTO n;
        IF n <> c.expected THEN
            RAISE EXCEPTION 'vault remotes: % has % rows after the migration, expected %', c.tbl, n, c.expected;
        END IF;
    END LOOP;
    SELECT count(*) INTO n FROM s3 LEFT JOIN vault_remote r ON r.vault_id = s3.vault_id
    WHERE (r.api_key_id, r.bucket, r.storage_tier_id, r.manifest_publish, r.bucket_probe)
        IS DISTINCT FROM (s3.api_key_id, s3.bucket, s3.storage_tier_id, s3.manifest_publish, s3.bucket_probe);
    IF n <> 0 THEN
        RAISE EXCEPTION 'vault remotes: % vaults did not keep their bucket', n;
    END IF;
END $$;
DROP TABLE vault_remote_migration_count;

ALTER TABLE s3 DROP COLUMN api_key_id, DROP COLUMN bucket, DROP COLUMN storage_tier_id, DROP COLUMN manifest_publish,
    DROP COLUMN bucket_probe;
