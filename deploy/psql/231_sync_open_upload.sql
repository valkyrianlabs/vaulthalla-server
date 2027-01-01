-- The multipart uploads this server has open in a vault's buckets, from their start until they are complete or taken back
-- (db::query::sync::OpenUpload, storage/OpenUploads.hpp). One that is left when no upload of this process has it any more was cut off,
-- and the bucket's next pass aborts it: a provider bills the parts of an unfinished upload until somebody does. Only what is here is
-- ever aborted, as others may write to the same bucket.
--   bucket      as it was named then: a remote can be given another one, which has no such upload
--   server_run  the process that started it
-- Safe to run again.
CREATE TABLE IF NOT EXISTS sync_open_upload
(
    remote_id  INTEGER     NOT NULL REFERENCES vault_remote (id) ON DELETE CASCADE,
    upload_id  TEXT        NOT NULL,
    bucket     TEXT        NOT NULL,
    object_key TEXT        NOT NULL,
    server_run TEXT        NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (remote_id, upload_id)
);
