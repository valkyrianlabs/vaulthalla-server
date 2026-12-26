-- The S3 gateway lists a vault's files as they are; s3_gateway_object keeps only what a PUT stated.
--
-- Until now a bucket's listing was read from s3_gateway_object, a table that was filled before each listing with the
-- rows it lacked and never corrected: a file replaced, renamed or deleted on another surface (the mount, the web
-- console, a sync pass) kept its old row. For a vault whose provider keys are opaque names (opaque_v1) the rows were
-- copied from the provider's index, so the listing showed `o/<uid>` and none of the vault's files.
--
-- From here on the objects of a bucket are read from fs_entry and files at the time of each request
-- (db::query::s3::ObjectState). A row of this table is one of two things:
--   * what a PUT through the gateway stated about the file it wrote (the MD5 ETag, the content type, the storage
--     class, the parts, the user metadata beside it), bound to that file's content generation;
--   * a directory marker: a key that ends in '/', which has no file.
--
-- s3_gateway_object.file_generation   the files.encryption_iv of the file the PUT wrote ('' for a file that has none,
--                                     an empty one). Every content write gives a file a new IV, so the record counts
--                                     exactly while the file is still that content; a re-seal of the same plaintext
--                                     (key rotation, format or layout conversion) moves the record along with the
--                                     file. NULL only for a directory marker.

ALTER TABLE s3_gateway_object ADD COLUMN IF NOT EXISTS file_generation TEXT DEFAULT NULL;

-- A record a PUT (or `vh s3-gateway bucket backfill --calculate-etags`) wrote is kept where the file at its key still
-- has the size that record states. Nothing recorded which generation a row described, so this is the one check there
-- is: a file replaced before this migration by another of exactly the same size keeps the ETag it showed until now,
-- up to its next write. Rows that describe no PUT are left out:
--   * '"vh-meta-...' ETags: rows the listing derived from the file's own row;
--   * rows without a content type that the provider's index also has: copied from that index (a PUT always records a
--     content type), with the provider's ETag, which for an encrypted upstream is not the plaintext's.
UPDATE s3_gateway_object o
SET file_generation = COALESCE(f.encryption_iv, '')
FROM fs_entry e
JOIN files f ON f.fs_entry_id = e.id
WHERE o.file_generation IS NULL
  AND RIGHT(o.object_key, 1) <> '/'
  AND e.vault_id = o.vault_id
  AND e.path = '/' || o.object_key
  AND o.size_bytes = f.size_bytes
  AND o.etag NOT LIKE '"vh-meta-%'
  AND (o.content_type IS NOT NULL
       OR NOT EXISTS (SELECT 1 FROM remote_object_index r
                      WHERE r.vault_id = o.vault_id AND r.object_key = o.object_key));

-- Every other row said nothing a file's rows or the provider's index don't say, or described a file that is gone or
-- has changed since: derived rows, opaque object names (`o/<uid>`, `.vaulthalla/...`), files renamed or deleted
-- elsewhere. Their user metadata goes with them (s3_gateway_object_metadata, ON DELETE CASCADE).
DELETE FROM s3_gateway_object
WHERE file_generation IS NULL
  AND RIGHT(object_key, 1) <> '/';

-- A listing reads the directory markers of a bucket by key range, apart from the PUT records beside them.
CREATE INDEX IF NOT EXISTS idx_s3_gateway_object_markers
    ON s3_gateway_object (vault_id, object_key text_pattern_ops)
    WHERE RIGHT(object_key, 1) = '/';

-- A bucket whose provider keys are paths also lists the objects only the provider has, in S3's order (bytes).
CREATE INDEX IF NOT EXISTS idx_remote_object_index_vault_key_bytes
    ON remote_object_index (vault_id, object_key text_pattern_ops);
