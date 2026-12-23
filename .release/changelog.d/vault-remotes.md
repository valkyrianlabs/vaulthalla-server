- Add migration 203: a vault's bucket is a `vault_remote` row, and everything recorded about a bucket names it. The
  migration runs in one transaction, checks its row counts and has no downgrade: restore a database dump to go back.
- Detaching a vault removes its pending manifest publish, and versions of the old bucket no longer show as recovery
  points of a bucket attached later.
- Add migration 204, which prepares the database for vaults with several buckets: a name, state and read order per
  bucket, which bucket holds which recovery envelope, and which has deleted a trashed file. No bucket is contacted.
- An upload whose checksum the provider reports differently (AWS, Cloudflare R2, Backblaze B2) now counts as failed and
  is sent again by the next sync.
- Add `vh vault remote add|list|set|remove` and ws `vault.remote.add|list|set|remove`: up to four buckets per encrypted
  vault, filled by the ordinary sync. `add` only estimates until `--yes` (ws `start`), and `remove` only reports until
  `--confirm` (ws `confirm`), both with a keys step-up. Removing a bucket never writes or deletes there.
- `vh vault recover` and ws `vault.recover` report when the recovered manifest was published (`published_at`).
- Add `--remote` to `vh vault sync`, `vh vault sync reconcile|inventory|dry-run`, `vh vault storage probe`, `vh vault remote
  access|status`, `vh fs tier` and `vh fs restore`, and an optional `remote_id` to `storage.vault.sync`,
  `vault.remote.status`, `vault.storage.probe` and `pricing.budget.preflight`. With several buckets and none named, a
  command about one bucket answers `remote_required`.
- Add `remotes` to vaults over ws, and `remote` and `paused` to the health report's restricted remotes. A paused bucket
  degrades health.
- `storage.vault.update` and `vh vault update` refuse a mirror policy that a vault with several buckets can't have, as
  `vh vault sync set` does.
- `vh vault keys rotate` rotates vaults with several buckets. With several buckets or archived objects it only reports until
  `--yes`: add the flag to scripts that rotate such a vault, `all` included. Other vaults start at once, as before.
- A key rotation of an S3 vault with opaque object names no longer holds a whole file in memory: a file that isn't on disk
  goes through a temporary file, so the disk needs room for it twice.
- Fix: a key export, and the recovery envelopes in the bucket, now also cover key versions that only a bucket's objects or
  its manifest still use. Until the next sync after a finished rotation, and longer for unchanged parts of the manifest, an
  export could lack the key the bucket's manifest was sealed under. Export the keys of rotated S3 vaults again.
- Fix: a manifest names the key version of the object the bucket holds. A file edited after a rotation and not uploaded yet
  was listed under the new key, and a recovery from the bucket couldn't open it.
- Fix: the export of a deleted vault carries every key version the server still holds.
