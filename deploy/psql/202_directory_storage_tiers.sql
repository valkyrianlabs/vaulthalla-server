-- Storage tier per directory of an S3 vault: a file's content takes the tier of its nearest ancestor directory that has
-- a row here, else the vault's (s3.storage_tier_id). By the directory's id, so a rename or move keeps it and deleting
-- the directory drops it. tier_id is the provider-local id, as in s3.storage_tier_id.
CREATE TABLE IF NOT EXISTS directory_storage_tier
(
    directory_id INTEGER PRIMARY KEY REFERENCES directories (fs_entry_id) ON DELETE CASCADE,
    tier_id      TEXT NOT NULL CHECK (tier_id <> '')
);
