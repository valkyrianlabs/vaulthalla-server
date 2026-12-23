-- Keep on disk, and freeing disk (design/storage/several-buckets.md, section 5).
--
-- local_pin       whether an entry stays on this server's disk: the nearest setting at or above a file decides, and
--                 without one the file may be freed. By the entry's id, so a rename or move keeps it and deleting the
--                 entry drops it.
-- file_local_use  when a file was last opened or written, for freeing the least recently used first. Written at most once
--                 an hour per file; a file without a row counts by its modification date.
-- s3.local_limit_bytes   how much of the vault's content may stay on this server's disk. NULL: no limit, nothing is
--                        freed by itself. Every existing vault has none.
-- s3.local_bytes, .local_measured_at, .local_stays   what the last check of the limit found: the bytes on disk, when,
--                        and, while the limit isn't met, what stays and why ({reason: {files, bytes}}).

CREATE TABLE local_pin
(
    entry_id INTEGER PRIMARY KEY REFERENCES fs_entry (id) ON DELETE CASCADE,
    keep     BOOLEAN NOT NULL
);

CREATE TABLE file_local_use
(
    file_id      INTEGER PRIMARY KEY REFERENCES files (fs_entry_id) ON DELETE CASCADE,
    last_used_at TIMESTAMPTZ NOT NULL
);

ALTER TABLE s3
    ADD COLUMN local_limit_bytes BIGINT      DEFAULT NULL
        CONSTRAINT s3_local_limit_bytes_check CHECK (local_limit_bytes > 0),
    ADD COLUMN local_bytes       BIGINT      DEFAULT NULL,
    ADD COLUMN local_measured_at TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN local_stays       JSONB       DEFAULT NULL;
