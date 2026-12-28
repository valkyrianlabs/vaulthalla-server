- S3 vaults whose buckets have readable names follow their bucket, and it them, whatever the strategy; conflict setting `auto`
  (`keep_newest` before) is the default for new vaults; the bucket is listed regularly (`--list-every`). Migration 211.
- A bucket without the vault's files and without Vaulthalla's index, readable or encrypted, stops the sync instead of removing files here
  (`vh vault sync bucket <vault> --upload-again`, ws `sync.bucket.get`, `sync.bucket.resend`).
- Files that mirrors never sent because of their conflict policy are uploaded.
- What a bucket replaced or removed here stays in the trash for at least 24 hours, outside its size limit. A vault with a bucket
  always has a trash, of an hour or more.
- Health: `system.storage.bucket_stopped`, `.files_unsent`, `.never_sent`.
