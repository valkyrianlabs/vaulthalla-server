- Add migration 203: a vault's bucket is a `vault_remote` row, and everything recorded about a bucket names it. A vault
  has at most one, as before. The migration runs in one transaction, checks its row counts and has no downgrade: restore
  a database dump to go back.
- Detaching a vault removes its pending manifest publish, and versions of the old bucket no longer show as recovery
  points of a bucket attached later.
- Add migration 204, which prepares the database for vaults with several buckets: a name, state and read order per
  bucket, which bucket holds which recovery envelope, and which has deleted a trashed file. No bucket is contacted.
- An upload whose checksum the provider reports differently (AWS, Cloudflare R2, Backblaze B2) now counts as failed and
  is sent again by the next sync.
