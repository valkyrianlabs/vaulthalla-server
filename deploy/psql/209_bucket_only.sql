-- "Only in the bucket" for a file or folder (design/storage/several-buckets.md, section 5).
--
-- local_pin.bucket_only     its files leave this server's disk by themselves once every bucket is proven to have them,
--                           whatever the vault's sync strategy. keep and bucket_only both false: the vault's own behaviour,
--                           below a folder that says otherwise.
-- local_pin.archived_ok_at, .archived_ok_by   when somebody agreed that they go even though their only other copies are
--                           archived, and who. Without it such files stay.
-- file_local_use.fetched_at when a file was last fetched from a bucket to this disk: one that goes by itself stays longer
--                           after that when only archived copies would be left.
-- file_lost                 files with content that are neither on this server's disk nor, as this server knows them, in a
--                           bucket. Found by a sync pass (every regular one tells it anew), which never acts on them.
--                           'missing': no bucket has an object; 'changed': the bucket has another one in its place.

ALTER TABLE local_pin
    ADD COLUMN bucket_only    BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN archived_ok_at TIMESTAMPTZ DEFAULT NULL,
    ADD COLUMN archived_ok_by INTEGER     DEFAULT NULL REFERENCES users (id) ON DELETE SET NULL,
    ADD CONSTRAINT local_pin_one_setting CHECK (NOT (keep AND bucket_only)),
    ADD CONSTRAINT local_pin_archived_ok CHECK (bucket_only OR archived_ok_at IS NULL);

ALTER TABLE file_local_use
    ADD COLUMN fetched_at TIMESTAMPTZ DEFAULT NULL;

CREATE TABLE file_lost
(
    file_id INTEGER PRIMARY KEY REFERENCES files (fs_entry_id) ON DELETE CASCADE,
    what    VARCHAR(16) NOT NULL CHECK (what IN ('missing', 'changed')),
    since   TIMESTAMPTZ NOT NULL DEFAULT now()
);
