-- A bucket that holds a newer state of its vault than this server remembers (design/sync/restored-server.md): the server
-- was restored from an older backup, or another one runs with a copy of its database. The two look alike, so a person
-- decides; until then nothing is written to the bucket.
--
-- One row per remote while it is so, and until the first pass after taking the bucket's state in has left nothing open.
--
-- seen         which state of the bucket: the SHA-256 of its manifest root. A decision holds for exactly this one.
-- etag         of the root object, so that a waiting vault costs one HEAD per pass.
-- epoch        of that root; NULL while this server can't open it.
-- key_version  the key it is sealed with, when that is newer than any this server holds (the backup is from before a key
--              rotation); NULL once it could be opened.
-- known_*      the last root this server remembers.
-- moved_at     the bucket changed while this server only watched: another server is writing to it.
-- accepted_*   a person decided to take the state `seen` in; cleared when the bucket changes before that has happened.
-- taken_at     the state was taken in and nothing waits any more. The row stays while files changed on both sides are open
--              conflicts: these are asked about whatever the vault's policy says.

CREATE TABLE remote_ahead
(
    remote_id    INTEGER PRIMARY KEY REFERENCES vault_remote (id) ON DELETE CASCADE,
    vault_id     INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    seen         TEXT        NOT NULL CHECK (seen <> ''),
    etag         TEXT        DEFAULT NULL,
    epoch        BIGINT      DEFAULT NULL,
    key_version  INTEGER     DEFAULT NULL,
    published_at TIMESTAMPTZ DEFAULT NULL,
    known_epoch  BIGINT      DEFAULT NULL,
    known_at     TIMESTAMPTZ DEFAULT NULL,
    found_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    moved_at     TIMESTAMPTZ DEFAULT NULL,
    accepted_at  TIMESTAMPTZ DEFAULT NULL,
    accepted_by  TEXT        DEFAULT NULL,
    taken_at     TIMESTAMPTZ DEFAULT NULL,
    CHECK (epoch IS NOT NULL OR key_version IS NOT NULL)
);

CREATE INDEX remote_ahead_vault_idx ON remote_ahead (vault_id);
