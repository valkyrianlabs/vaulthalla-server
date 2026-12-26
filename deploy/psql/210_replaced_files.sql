-- What a file held before its content was replaced waits in the trash like a deleted file, and a person who uploads over a
-- name that is taken can be told what is known of both contents (design: .claude/context/trash.md, "Replaced content").
--
-- files_trashed.content_of   the row is not a file but what the file with this uid held until it was replaced. The file
--                            goes on, under its own uid, so object_uid is null: no bucket object is this row's to delete,
--                            and neither manifests nor linked servers see it. While blob_id is null too, the content is only
--                            in the bucket, as the object the file's next upload takes the place of; it is fetched first.
--
-- content_facts              what is known of a sealed generation's content (files, trash rows and versions name it by
--                            their encryption_iv):
--   fingerprint              keyed BLAKE2b of the generation and the content's BLAKE2b, under a key from the vault key the
--                            generation is sealed with. Without that key it says nothing, not even whether two files are
--                            equal; the server can check one content against it. Null: not known.
--   modified_at              when the content was last changed where it came from, as the uploading client said. Not the
--                            time of the upload. Null: nobody said.
--
-- upload_session_file        source_modified_at: the client's date of the file. confirmed: a person was asked before it
--                            replaces what is there.
--
-- users.ask_before_replace   whether this person is asked before an upload of theirs replaces a file (ops::replace). Without
--                            the question the content still goes into the trash.

ALTER TABLE files_trashed ADD COLUMN content_of UUID;
ALTER TABLE files_trashed
    ADD CONSTRAINT files_trashed_content_of_check CHECK (content_of IS NULL OR object_uid IS NULL);
CREATE INDEX idx_files_trashed_content_of ON files_trashed (vault_id, content_of)
    WHERE content_of IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE content_facts
(
    vault_id    INTEGER NOT NULL REFERENCES vault (id) ON DELETE CASCADE,
    generation  TEXT    NOT NULL CHECK (generation <> ''),
    fingerprint BYTEA   CHECK (octet_length(fingerprint) = 32),
    modified_at TIMESTAMPTZ,
    PRIMARY KEY (vault_id, generation)
);

ALTER TABLE upload_session_file
    ADD COLUMN source_modified_at TIMESTAMPTZ,
    ADD COLUMN confirmed          BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE users ADD COLUMN ask_before_replace BOOLEAN NOT NULL DEFAULT true;
