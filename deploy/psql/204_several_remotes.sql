-- Several remotes per vault (design/storage/several-buckets.md, section 2, slice 2a).
--
-- vault_remote loses the index that allowed one bucket per vault and gains what only several need:
--   name       what a person calls the remote ("aws", "b2"), unique within the vault
--   read_rank  place in the order content is read in; NULL: by price, then by age
--   state      filling   added, and not holding everything yet
--              active    holds everything, as far as its last pass knows
--              paused    no pass runs and nothing is read from it
--              removing  being taken away
--   added_at, active_at
--
-- remote_key_envelope   which recovery envelopes a bucket holds (vault_key_envelope says which exist)
-- trash_remote_purge    which buckets have deleted a trashed file's object (purged_at: and published that). The rows go
--                       once every bucket has; while there is one, the file can't come back from the trash.
-- remote_object_index.verified   the provider's checksum of the stored object was compared with what was sent, and
--                                they agreed. FALSE: never compared, or the provider's ETag is no checksum.
--
-- Existing vaults: their bucket is active. What is known already is filled in, and no bucket is contacted.

DROP INDEX vault_remote_one_per_vault;

-- The name a remote gets when nobody chose one (db::query::vault::Remote::insert uses it too).
CREATE FUNCTION vh_remote_short_name(provider TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE AS
$$
SELECT CASE provider
           WHEN 'AWS' THEN 'aws'
           WHEN 'Cloudflare R2' THEN 'r2'
           WHEN 'Backblaze B2' THEN 'b2'
           WHEN 'Other' THEN 's3'
           ELSE lower(regexp_replace(provider, '[^A-Za-z0-9]+', '-', 'g'))
       END
$$;

ALTER TABLE vault_remote
    ADD COLUMN name      TEXT,
    ADD COLUMN read_rank INTEGER     DEFAULT NULL,
    ADD COLUMN state     TEXT        NOT NULL DEFAULT 'active'
        CONSTRAINT vault_remote_state_check CHECK (state IN ('filling', 'active', 'paused', 'removing')),
    ADD COLUMN added_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD COLUMN active_at TIMESTAMPTZ DEFAULT NULL;

UPDATE vault_remote r
SET name     = vh_remote_short_name(k.provider),
    added_at = COALESCE((SELECT a.cutover_at FROM vault_remote_attach a WHERE a.vault_id = r.vault_id), v.created_at,
                        CURRENT_TIMESTAMP)
FROM api_keys k, vault v
WHERE k.id = r.api_key_id AND v.id = r.vault_id;
UPDATE vault_remote SET active_at = added_at;

ALTER TABLE vault_remote
    ALTER COLUMN name SET NOT NULL,
    ADD CONSTRAINT vault_remote_name_check CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,31}$'),
    ADD CONSTRAINT vault_remote_name_key UNIQUE (vault_id, name);

CREATE TABLE remote_key_envelope
(
    remote_id  INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    kid        TEXT        NOT NULL,
    written_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (remote_id, kid)
);

-- An envelope whose bytes the database doesn't hold is in the vault's bucket (migration 138).
INSERT INTO remote_key_envelope (remote_id, kid, written_at)
SELECT r.id, e.kid, min(e.written_at)
FROM vault_key_envelope e JOIN vault_remote r ON r.vault_id = e.vault_id
WHERE e.envelope IS NULL
GROUP BY r.id, e.kid;

CREATE TABLE trash_remote_purge
(
    trash_id  INTEGER     NOT NULL REFERENCES files_trashed (id) ON DELETE CASCADE,
    remote_id INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    purged_at TIMESTAMPTZ DEFAULT NULL,
    PRIMARY KEY (trash_id, remote_id)
);
CREATE INDEX idx_trash_remote_purge_remote ON trash_remote_purge (remote_id);

ALTER TABLE remote_object_index ADD COLUMN verified BOOLEAN NOT NULL DEFAULT FALSE;
-- An attach proved each object it sent; the row is still that object while the ETag is the same.
UPDATE remote_object_index i SET verified = TRUE
FROM vault_remote_attach_item a
WHERE a.vault_id = i.vault_id AND a.object_key = i.object_key AND a.kind = 'content' AND a.state = 'verified'
  AND a.etag IS NOT NULL AND trim(BOTH '"' FROM a.etag) = trim(BOTH '"' FROM i.etag);
