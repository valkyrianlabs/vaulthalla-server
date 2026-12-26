-- Hybrid vaults: each top-level entry of an S3 vault is stored on this server's disk or in the cloud only
-- (.claude/context/hybrid-vaults.md).
--
-- rsync.strategy 'hybrid'   one way like a mirror, from this server to the bucket. No vault becomes one by this migration.
-- local_pin.cloud           hybrid vaults: a top-level entry whose files leave this server's disk by themselves once every
--                           bucket is proven to have them. keep: it stays on the disk, as without a row. On the vault's root:
--                           what new top-level entries start with. Rows of anything deeper mean nothing there, and cloud means
--                           nothing in another vault.
-- local_pin.archived_ok_at, .archived_ok_by   when somebody agreed that files go even though their only other copies are
--                           archived, and who. Without it such files stay.
-- file_local_use.fetched_at when a file was last fetched from a bucket to this disk: one that goes by itself stays longer
--                           after that when only archived copies would be left.
-- file_lost                 files with content that are neither on this server's disk nor, as this server knows them, in a
--                           bucket. Found by a sync pass (every regular one tells it anew), which never acts on them.
--                           'missing': no bucket has an object; 'changed': the bucket has another one in its place.

ALTER TABLE rsync DROP CONSTRAINT IF EXISTS rsync_strategy_check;
ALTER TABLE rsync ADD CONSTRAINT rsync_strategy_check CHECK (strategy IN ('cache', 'sync', 'mirror', 'hybrid'));

ALTER TABLE s3_gateway_upstream_profile DROP CONSTRAINT IF EXISTS s3_gateway_upstream_profile_sync_strategy_check;
ALTER TABLE s3_gateway_upstream_profile ADD CONSTRAINT s3_gateway_upstream_profile_sync_strategy_check
    CHECK (sync_strategy IN ('cache', 'sync', 'mirror', 'hybrid'));

ALTER TABLE local_pin
    ADD COLUMN cloud          BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN archived_ok_at TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN archived_ok_by INTEGER     DEFAULT NULL REFERENCES users (id) ON DELETE SET NULL,
    ADD CONSTRAINT local_pin_one_setting CHECK (NOT (keep AND cloud)),
    ADD CONSTRAINT local_pin_archived_ok CHECK (cloud OR archived_ok_at IS NULL);

ALTER TABLE file_local_use
    ADD COLUMN fetched_at TIMESTAMPTZ DEFAULT NULL;

CREATE TABLE file_lost
(
    file_id INTEGER PRIMARY KEY REFERENCES files (fs_entry_id) ON DELETE CASCADE,
    what    VARCHAR(16) NOT NULL CHECK (what IN ('missing', 'changed')),
    since   TIMESTAMPTZ NOT NULL DEFAULT now()
);
