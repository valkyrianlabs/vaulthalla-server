-- The trash keeps a deleted file for a set time, with its content (design: .claude/context/trash.md).
--
-- files_trashed
--   held_since      since when the file waits: its time runs from here. trashed_at stays what it is (when it was deleted,
--                   replicated to linked servers). Files that wait already get the full time from this migration on.
--   cause           deleted | replaced (another file took its place) | sync (sync took it away, not a person)
--   by_program      the mounted drive or the S3 gateway did it, which can't ask anybody. Of many saves of one file only
--                   one an hour and the newest stay.
--   blob_id         the content this server holds of it (recovery_blob); null: only a bucket has it, or nobody
--   emptied_at/why  the end of its wait: from then on it can't be restored, and passes delete it from the vault's
--                   buckets. time | person | room (the disk was low, or a vault's quota used up) | size (larger than the
--                   trash may be, or the oldest in a full one) | superseded (a later save of the same file waits) |
--                   missing (nobody holds its content). deleted_at is set when that is done everywhere.
--   remote_etag     path-named buckets: the object the bucket had under the file's name when it was deleted; null: none. Its
--                   ETag, or before a listing gave one: iv:<its generation>, hash:<its content hash> or nothing known ('').
--                   The name can be in use again, and then the object may be another file's.
--   trashed_by_name who deleted it, where another server that writes to the same bucket did: its account's name. The two
--                   describe the bucket's state in the same words then (trashed_by is null, or this server's own account).
--   the rest        what the file's rows said of it, so that a restore brings all of it back. Null on older rows, except
--                   what the bucket index knows.
--
-- vault_recovery_policy
--   trash_keep_seconds   the vault's own time; null: the server's (config.yaml trash.keep), as it changes; 0: off. Vaults
--                        where sync itself replaces files keep an hour at least whatever it says (trash/Hold.hpp).
--   trash_max_bytes      what the vault's trash may take of this server's disk, below the server's own limit
--                        (trash.max_size); null: only that one.

ALTER TABLE files_trashed
    ADD COLUMN held_since                 TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD COLUMN cause                      TEXT        NOT NULL DEFAULT 'deleted'
        CONSTRAINT files_trashed_cause_check CHECK (cause IN ('deleted', 'replaced', 'sync')),
    ADD COLUMN by_program                 BOOLEAN     NOT NULL DEFAULT false,
    ADD COLUMN blob_id                    BIGINT      REFERENCES recovery_blob (id),
    ADD COLUMN emptied_at                 TIMESTAMPTZ,
    ADD COLUMN emptied_why                TEXT
        CONSTRAINT files_trashed_emptied_why_check CHECK (emptied_why IN ('time', 'person', 'room', 'disk', 'size', 'superseded', 'missing')),
    ADD COLUMN remote_etag                TEXT,
    ADD COLUMN trashed_by_name            TEXT,
    ADD COLUMN encryption_iv              TEXT,
    ADD COLUMN encrypted_with_key_version INTEGER,
    ADD COLUMN content_hash               TEXT,
    ADD COLUMN mime_type                  TEXT,
    ADD COLUMN mode                       INTEGER,
    ADD COLUMN owner_uid                  INTEGER,
    ADD COLUMN group_gid                  INTEGER,
    ADD COLUMN created_at                 TIMESTAMPTZ,
    ADD COLUMN modified_at                TIMESTAMPTZ,
    ADD COLUMN created_by                 INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    ADD COLUMN last_modified_by           INTEGER     REFERENCES users (id) ON DELETE SET NULL,
    ADD CONSTRAINT files_trashed_emptied_check CHECK ((emptied_at IS NULL) = (emptied_why IS NULL));

CREATE INDEX idx_files_trashed_blob ON files_trashed (blob_id) WHERE blob_id IS NOT NULL;
CREATE INDEX idx_files_trashed_held ON files_trashed (held_since) WHERE deleted_at IS NULL AND emptied_at IS NULL;
CREATE INDEX idx_files_trashed_vault_path ON files_trashed (vault_id, path) WHERE deleted_at IS NULL;

-- In a vault without a bucket nothing of them is left: until now a delete took the content off the disk at once, the trash
-- was emptied again with every pass, and nothing ever ended the row. They are over, and don't get a new time. (A linked
-- server's copy follows its core, whose own upgrade ends them.)
UPDATE files_trashed t SET deleted_at = CURRENT_TIMESTAMP
WHERE t.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM vault_remote r WHERE r.vault_id = t.vault_id)
  AND NOT EXISTS (SELECT 1 FROM mirror_vault m WHERE m.vault_id = t.vault_id AND m.role IN ('mirror', 'orphaned'));

-- What the bucket index knows of files that wait already: their generation, and the object of a path-named bucket. A linked
-- server's copy of a vault is written only as its core says (vh_mirror_gate), and this is this server's own note.
-- An opaque object's name is its file's uid in the base32 of vl-keykit: 128 bits and two zero ones, five at a time.
CREATE FUNCTION pg_temp.vh_uid_base32(uid UUID) RETURNS TEXT AS $$
    SELECT string_agg(substr('0123456789abcdefghjkmnpqrstvwxyz',
                             substring(('x' || replace(uid::text, '-', ''))::bit(128) || B'00' FROM n * 5 + 1 FOR 5)::bit(5)::integer + 1,
                             1), '' ORDER BY n)
    FROM generate_series(0, 25) n;
$$ LANGUAGE sql;

DO $$
BEGIN
    PERFORM set_config('vh.mirror_local', 'on', true);
    UPDATE files_trashed t
    SET encryption_iv              = i.encryption_iv,
        encrypted_with_key_version = i.encrypted_with_key_version,
        content_hash               = i.content_hash,
        remote_etag                = CASE WHEN o.opaque THEN NULL ELSE COALESCE(i.etag, 'iv:' || NULLIF(i.encryption_iv, ''), 'hash:' || i.content_hash, '') END
    FROM (SELECT s.vault_id, s.storage_layout = 'opaque_v1' AS opaque FROM s3 s) o, remote_object_index i
    WHERE t.vault_id = o.vault_id AND t.deleted_at IS NULL AND i.vault_id = o.vault_id
      AND i.object_key = CASE WHEN o.opaque THEN 'o/' || pg_temp.vh_uid_base32(t.object_uid) ELSE ltrim(t.path, '/') END;
    PERFORM set_config('vh.mirror_local', '', true);
END $$;
DROP FUNCTION pg_temp.vh_uid_base32(UUID);

-- A file that is gone holds no content any more: its blob is free for the store's clean-up.
CREATE FUNCTION vh_trash_ended() RETURNS TRIGGER AS $$
BEGIN
    NEW.blob_id := NULL;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER vh_trash_ended BEFORE UPDATE OF deleted_at ON files_trashed FOR EACH ROW
    WHEN (NEW.deleted_at IS NOT NULL)
    EXECUTE FUNCTION vh_trash_ended();

-- As 111's, and a file that waits needs the key it is sealed under, wherever its content is.
CREATE OR REPLACE FUNCTION recovery_guard_retired_vault_key() RETURNS trigger AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM vault WHERE id = OLD.vault_id)
       AND (EXISTS (SELECT 1 FROM recovery_blob WHERE vault_id = OLD.vault_id AND key_version = OLD.version)
            OR EXISTS (SELECT 1 FROM files_trashed
                       WHERE vault_id = OLD.vault_id AND encrypted_with_key_version = OLD.version AND deleted_at IS NULL)
            OR EXISTS (SELECT 1 FROM upstream_object_version
                       WHERE vault_id = OLD.vault_id AND key_version = OLD.version AND gone_at IS NULL)) THEN
        RAISE EXCEPTION 'vault % key version % is still needed by recoverable data', OLD.vault_id, OLD.version
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN OLD;
END
$$ LANGUAGE plpgsql;

ALTER TABLE vault_recovery_policy
    ADD COLUMN trash_keep_seconds BIGINT
        CONSTRAINT vault_recovery_policy_trash_keep_check CHECK (trash_keep_seconds BETWEEN 0 AND 31536000),
    ADD COLUMN trash_max_bytes BIGINT
        CONSTRAINT vault_recovery_policy_trash_max_check CHECK (trash_max_bytes > 0);
