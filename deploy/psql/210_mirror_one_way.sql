-- A mirror goes one way, from this server to its bucket, without a conflict policy (.claude/context/sync-direction.md).
--
-- rsync.mirror_hold         what a mirror waits for until somebody has confirmed what happens to its bucket. 'bucket': nothing
--                           in the bucket that this server didn't put there is replaced or deleted; 'both': the bucket was in
--                           charge until now, so nothing is sent, replaced or deleted on either side. NULL: a mirror like any.
-- rsync.conflict_policy     keeps what it was while a mirror waits, so that the question can say it; without a meaning after.
-- sync_event.bucket_put_back  files sent again over what somebody else changed or deleted in the bucket
-- sync_event.bucket_removed   objects deleted from the bucket that no file of the vault put there
-- sync_event.bucket_held      objects left as they are because the mirror waits, or because it takes nothing over
--
-- keep_local mirrors stay exactly as they are. For the others the direction changes, so neither side loses anything until
-- somebody has said so.

ALTER TABLE rsync
    ADD COLUMN mirror_hold VARCHAR(8) DEFAULT NULL CHECK (mirror_hold IN ('bucket', 'both'));

UPDATE rsync
SET mirror_hold = CASE WHEN conflict_policy = 'keep_remote' THEN 'both' ELSE 'bucket' END
WHERE strategy = 'mirror' AND conflict_policy <> 'keep_local';

-- What buckets are made with: a new one is empty, so there is nothing to wait for.
UPDATE s3_gateway_upstream_profile SET conflict_policy = 'keep_local' WHERE sync_strategy = 'mirror';

ALTER TABLE sync_event
    ADD COLUMN bucket_put_back BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN bucket_removed  BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN bucket_held     BIGINT NOT NULL DEFAULT 0;
