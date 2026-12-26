# Sync direction: vaults that go one way

`RemotePolicy::serverDecides()` (mirror and [hybrid](hybrid-vaults.md)): this server's files are what the bucket is to hold. Decided by Cooper 2026-12-26.

- **One planner branch**: `planOneWay` in `core/src/sync/Planner.cpp`, for one bucket; `planForOneOfSeveral` always worked that
  way. No DeleteLocal, no Download over a file, no conflict record, with or without notifications. A file whose content isn't on
  disk (the vault was a cache) and whose object is gone or replaced is counted (`fillTally.missing`), never uploaded empty or
  replaced by what is there.
- **No conflict policy**: `ops::vaults::settleDirection` stores `keep_local` and refuses another one with the reason. On creating a
  mirror `ask`/`keep_newest` are accepted and ignored, as older apps send one; `keep_remote` is refused. Leaving `mirror` without
  naming a policy takes `vaults.s3.default_remote_conflict_policy`. JSON always says `conflict_policy: keep_local` for a mirror.
  Gateway upstream profiles: the same (`settleProfileDirection`).
- **`rsync.mirror_hold`** (migration 210): what waits for a person. `bucket`: nothing there that isn't known to be this server's is
  replaced or deleted. `both` (from `keep_remote`): nothing is sent either; its new objects still come down. Set by the migration
  for mirrors that weren't `keep_local`, and by `settleDirection` for a vault that becomes a mirror over a bucket with something
  else in it (`mirror_direction::holdFor`). `rsync.conflict_policy` keeps the old value while it waits; `confirmMirror` sets it.
  An encrypting vault's hold ends by itself after a full pass that held nothing (`Cloud::endIdleMirrorHold`): its bucket's unknown
  objects are orphans, which are never deleted. A waiting mirror can't get a second bucket (`mirror_not_local`).
- **Asking**: `ops::mirror_direction` plans the pass twice from the index (as it is, and without the hold) and shows the
  difference; `plan` names exactly that list. ws `sync.mirror.review`/`.confirm`, `vh vault sync mirror`, health
  `system.storage.mirror_unconfirmed`, audit `vault.sync.mirror.confirm`. Vault Edit and sync-config Edit.
- **What somebody else did**: `sync_event.bucket_put_back/_removed/_held`, summed over 30 days in `SyncRemoteParity.bucket_changes`.
  Own objects are recognised by the baseline's ETag; after a notification only that counts, as an overwrite may have the same size.
- **Notifications**: `--foreign-objects import` has no effect on a one-way vault. Under readable names a foreign object is a
  leftover and is deleted; with `ignore` that happens after the next full listing, as the applier doesn't index it.
- Two-sided detection (`classify`, baselines, conflict records) is unchanged for `cache` and `sync`.

Tests: `core/tests/unit/test_mirror_direction.cpp`.
