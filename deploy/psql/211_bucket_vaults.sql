-- Bucket vaults follow one rule, and hybrid vaults (.claude/context/bucket-rule.md, .claude/context/hybrid-vaults.md).
--
-- The rule: what changed on one side since the last sync, the other side follows; where both changed, the conflict setting
-- decides. It replaces what each strategy did on its own.
--
-- rsync.conflict_policy     'auto' is the new name of 'keep_newest': the latest change wins, whichever side made it.
-- rsync.list_every_seconds  how often a bucket whose files have readable names is listed: NULL by its size (hourly up to
--                           100,000 files, else daily), 0 never by itself.
-- rsync.tell_unsent         a mirror that never sent files of its own (its bucket was in charge): the first pass that sends them
--                           says so before it does.
-- vault_remote.listed_at    when a complete listing of the bucket was last taken over
-- vault_remote.stopped_at   the bucket isn't the one the vault knew: Vaulthalla's own objects are gone too. Nothing is sent to it
--                           or followed until somebody decides.
-- vault_remote.unsent_*     what tell_unsent said: files, bytes, when
-- sync_file_baseline.object_key   where the object was that both sides agreed on. A file with another name now was renamed: the
--                           old object goes once the new one is there, and it isn't missing at the new name. NULL: not known.
-- sync_sent                 what this server is about to send, until it is known to be there: an upload that was cut off can still
--                           arrive, and is never somebody else's change. 'vh-published' and 'vh-removed' in place of a content:
--                           what the bucket's own index says this server did there later than this database knows (it was
--                           restored from a backup).
-- sync_left                 objects under the name a file had before it was renamed: they go once the file is at its new name,
--                           and never come back as a file of their own.
-- sync_not_taken            objects that aren't taken over, and why. Every regular pass writes them anew; none is ever deleted.
-- sync_event.bucket_put_back   objects somebody else changed or deleted that were sent again
-- sync_event.bucket_followed   files replaced, removed or added here because of the bucket
-- sync_event.bucket_held       files and objects left as they are because of a rule: an open conflict, or not taken over
--
-- rsync.strategy 'hybrid'   each top-level entry is stored on this server's disk or in the cloud only. No vault becomes one by
--                           this migration.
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
ALTER TABLE rsync DROP CONSTRAINT IF EXISTS rsync_conflict_policy_check;
UPDATE rsync SET conflict_policy = 'auto' WHERE conflict_policy = 'keep_newest';
ALTER TABLE rsync ALTER COLUMN conflict_policy SET DEFAULT 'auto';
ALTER TABLE rsync ADD CONSTRAINT rsync_conflict_policy_check
    CHECK (conflict_policy IN ('auto', 'keep_local', 'keep_remote', 'ask'));

ALTER TABLE rsync
    ADD COLUMN list_every_seconds BIGINT  DEFAULT NULL CHECK (list_every_seconds >= 0),
    ADD COLUMN tell_unsent        BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE rsync SET tell_unsent = TRUE WHERE strategy = 'mirror' AND conflict_policy <> 'keep_local';

ALTER TABLE s3_gateway_upstream_profile DROP CONSTRAINT IF EXISTS s3_gateway_upstream_profile_sync_strategy_check;
ALTER TABLE s3_gateway_upstream_profile ADD CONSTRAINT s3_gateway_upstream_profile_sync_strategy_check
    CHECK (sync_strategy IN ('cache', 'sync', 'mirror', 'hybrid'));
ALTER TABLE s3_gateway_upstream_profile DROP CONSTRAINT IF EXISTS s3_gateway_upstream_profile_conflict_policy_check;
UPDATE s3_gateway_upstream_profile SET conflict_policy = 'auto' WHERE conflict_policy = 'keep_newest';
ALTER TABLE s3_gateway_upstream_profile ADD CONSTRAINT s3_gateway_upstream_profile_conflict_policy_check
    CHECK (conflict_policy IN ('auto', 'keep_local', 'keep_remote', 'ask'));

ALTER TABLE vault_remote
    ADD COLUMN listed_at    TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN stopped_at   TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN unsent_files BIGINT      DEFAULT NULL,
    ADD COLUMN unsent_bytes BIGINT      DEFAULT NULL,
    ADD COLUMN unsent_at    TIMESTAMPTZ DEFAULT NULL;

-- Only where the bucket is known to have the object under the file's present name: a file renamed since would look deleted there.
ALTER TABLE sync_file_baseline ADD COLUMN object_key TEXT DEFAULT NULL;
UPDATE sync_file_baseline b SET object_key = e.path
FROM fs_entry e, remote_object_index i
WHERE e.id = b.file_id AND i.remote_id = b.remote_id AND i.object_key = ltrim(e.path, '/');

CREATE TABLE sync_sent
(
    remote_id    INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    object_key   TEXT        NOT NULL,
    content_hash TEXT        NOT NULL,
    etag         TEXT        DEFAULT NULL,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (remote_id, object_key, content_hash)
);

CREATE TABLE sync_left
(
    remote_id  INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    object_key TEXT        NOT NULL,
    etag       TEXT        DEFAULT NULL,
    since      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (remote_id, object_key)
);

CREATE TABLE sync_not_taken
(
    remote_id  INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    object_key TEXT        NOT NULL,
    reason     VARCHAR(16) NOT NULL CHECK (reason IN ('archived', 'no_space', 'budget', 'name')),
    size_bytes BIGINT      NOT NULL DEFAULT 0,
    since      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (remote_id, object_key)
);

ALTER TABLE sync_event
    ADD COLUMN bucket_put_back BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN bucket_followed BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN bucket_held     BIGINT NOT NULL DEFAULT 0;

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
