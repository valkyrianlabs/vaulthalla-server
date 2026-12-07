-- Unfinished multipart upload cleanup (#537): what Vaulthalla last confirmed on a vault's bucket.
--
-- vault_recovery_policy.abort_incomplete_multipart_days (migration 181) is what the vault is configured to do, seven
-- days unless someone changed it. These columns record what the bucket's lifecycle rule was last confirmed to carry, so
-- the daemon's maintenance pass brings existing buckets to the configured value without anyone saving the setting, and
-- reads a bucket's lifecycle once after the upgrade (or once per retry interval after a failed attempt), not on every
-- pass. They live on the bucket, not on the policy row: a policy write is replicated to a vault's mirror, and what one
-- bucket carries is this node's fact.
--
--   multipart_cleanup_applied_days   days confirmed on the bucket (0: no cleanup action of ours); NULL: never confirmed
--   multipart_cleanup_attempted_at   the last attempt (a success or a failure)
--   multipart_cleanup_error          why the last attempt failed; NULL after a success
--
-- Additive and idempotent: nullable columns only, so every existing bucket starts unconfirmed.

ALTER TABLE upstream_bucket
    ADD COLUMN IF NOT EXISTS multipart_cleanup_applied_days INTEGER DEFAULT NULL
        CHECK (multipart_cleanup_applied_days BETWEEN 0 AND 365),
    ADD COLUMN IF NOT EXISTS multipart_cleanup_attempted_at TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN IF NOT EXISTS multipart_cleanup_error TEXT DEFAULT NULL;
