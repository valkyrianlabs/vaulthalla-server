-- What somebody changed in a bucket without Vaulthalla, and which of the previous files this server still keeps for a person
-- to decide about (design: .claude/context/outside-changes.md). The kept content itself is in the trash, like everything
-- else that was replaced or removed: a row of files_trashed that names its change waits until the change is decided.
--
-- outside_event              the changes found together: of one bucket, within the hour after the one before.
--   vault_files              the vault's files before it, for what is large
--   expected                 how many files the pass said it would be, while it still follows them
--   ends_at                  what it keeps goes then. NULL: it stays until somebody decides, or the room is needed
--   ends_since               since when it has had that end: the notices are at half the time, and an hour before
--   held_at, held_by         somebody asked to keep it until they decide, whatever the limit is
--   told                     the notices that went out: 1 at once, 2 at half the time, 3 an hour before the end
--   closed_at                nothing of it is left to decide
--
-- outside_change             one file of it, until it is decided. Later changes to the file go into the same row.
--   what                     changed | deleted | both (it was changed here as well)
--   server_won               both, and this server's version was the later one: what is kept is the bucket's
--   mine_*, theirs_*         size and time of both versions; theirs_source: the generation the bucket's has here
--   mine_kept, theirs_kept   the trash row that has it. Other rows that name the change are versions in between
--   lost                     why nothing (more) is kept: not_here (only the bucket had it), not_fetched (the bucket's version:
--                            no room for it, or it is archived), let_go (the room was needed)
--   decision                 keep (as it is now) | mine | theirs | time (nobody decided)
--
-- files_trashed.outside      the change this content is kept for

CREATE TABLE outside_event
(
    id          BIGSERIAL PRIMARY KEY,
    vault_id    INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    remote_id   INTEGER     DEFAULT NULL REFERENCES vault_remote (id) ON DELETE SET NULL,
    remote_name TEXT        NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    vault_files BIGINT      NOT NULL DEFAULT 0,
    expected    BIGINT      NOT NULL DEFAULT 0,
    ends_at     TIMESTAMPTZ DEFAULT NULL,
    ends_since  TIMESTAMPTZ DEFAULT NULL,
    held_at     TIMESTAMPTZ DEFAULT NULL,
    held_by     INTEGER     DEFAULT NULL REFERENCES users (id) ON DELETE SET NULL,
    told        SMALLINT    NOT NULL DEFAULT 0,
    closed_at   TIMESTAMPTZ DEFAULT NULL,
    CHECK ((ends_at IS NULL) = (ends_since IS NULL))
);
CREATE INDEX idx_outside_event_open ON outside_event (vault_id, remote_id) WHERE closed_at IS NULL;

CREATE TABLE outside_change
(
    id            BIGSERIAL PRIMARY KEY,
    event_id      BIGINT      NOT NULL REFERENCES outside_event (id) ON DELETE CASCADE,
    vault_id      INTEGER     NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    file_uid      UUID        DEFAULT NULL,
    path          TEXT        NOT NULL,
    what          TEXT        NOT NULL CHECK (what IN ('changed', 'deleted', 'both')),
    server_won    BOOLEAN     NOT NULL DEFAULT FALSE,
    mine_bytes    BIGINT      DEFAULT NULL,
    mine_at       TIMESTAMPTZ DEFAULT NULL,
    theirs_bytes  BIGINT      DEFAULT NULL,
    theirs_at     TIMESTAMPTZ DEFAULT NULL,
    theirs_etag   TEXT        DEFAULT NULL,
    theirs_source TEXT        DEFAULT NULL,
    mine_kept     INTEGER     DEFAULT NULL REFERENCES files_trashed (id) ON DELETE SET NULL,
    theirs_kept   INTEGER     DEFAULT NULL REFERENCES files_trashed (id) ON DELETE SET NULL,
    lost          TEXT        DEFAULT NULL CHECK (lost IN ('not_here', 'not_fetched', 'let_go')),
    changed_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at    TIMESTAMPTZ DEFAULT NULL,
    decided_by    INTEGER     DEFAULT NULL REFERENCES users (id) ON DELETE SET NULL,
    decision      TEXT        DEFAULT NULL CHECK (decision IN ('keep', 'mine', 'theirs', 'time')),
    CHECK ((decided_at IS NULL) = (decision IS NULL))
);
CREATE INDEX idx_outside_change_event ON outside_change (event_id, path);
CREATE INDEX idx_outside_change_path ON outside_change (vault_id, path) WHERE decided_at IS NULL;
CREATE INDEX idx_outside_change_uid ON outside_change (vault_id, file_uid) WHERE decided_at IS NULL;
CREATE INDEX idx_outside_change_mine ON outside_change (mine_kept) WHERE mine_kept IS NOT NULL;
CREATE INDEX idx_outside_change_theirs ON outside_change (theirs_kept) WHERE theirs_kept IS NOT NULL;

ALTER TABLE files_trashed ADD COLUMN outside BIGINT DEFAULT NULL REFERENCES outside_change (id) ON DELETE SET NULL;
CREATE INDEX idx_files_trashed_outside ON files_trashed (outside) WHERE outside IS NOT NULL;
