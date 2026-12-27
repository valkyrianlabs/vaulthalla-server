# Hybrid vaults: on disk, or in the cloud only

Sync strategy `hybrid` (migration 211, decided by Cooper 2026-12-26). Always encrypted, so this server decides (`bucket-rule.md`), and each
**top-level** entry is stored on this server's disk and in the bucket, or in the cloud only. Everything below is stored as its
top-level entry is: no nesting, no exceptions inside a mirror. Operator docs: `docs/vaults/s3-r2-vaults.md` "Hybrid Vaults".

- **Words**: "Store on disk" / "Store in cloud" everywhere. Never pin, policy, override or bucket-only in a text.
- **Where it is set**: `local_pin.cloud` on the top-level entry; on the root it is what new entries start with. `keep` is "on
  disk". `space::Pins::inCloud(path)` goes by `topOf(path)`. The setting follows a rename. What is moved to the top keeps how it
  was stored (`db::query::fs::LocalSpace`, called from `fs::Filesystem`), and what is moved out of a cloud entry isn't fetched.
- **Files leave by themselves**: `LocalSpaceMover` (one thread) calls `moveOut()`; `Decider` alone decides and deletes, as for
  `vh fs free`, right after proving that every bucket can give the bytes back. Kept for a day after a use, a week after a fetch when
  only archived copies would be left. Previews are made before. Nothing is stored about progress: the disk says what is left.
- **Archives**: storing something in the cloud whose files are, or will be, archived needs an agreement once
  (`archived_ok_at/_by`, refusal `archived_only`). Without one the files stay (`Why::NotAgreed`, health `cloud_stays`).
- **A missing copy is never a deletion.** The planner takes a file that isn't on disk as intended; an object that is gone or was
  replaced is recorded in `file_lost` (migration 211) and shown in health, `vh fs store <vault> /`, the vault's settings. A file on
  disk is uploaded again. No conflict record ever comes from a hybrid vault.
- **Refused** (`space::cloudRefusal`, `ops::hybrid`): readable names, local versioning, mirrored by or offered to a linked server,
  replicated buckets (`vault_replicated`), joining one (`join_hybrid`), changing the bucket's name while files are nowhere else.
- Servers from before hybrid vaults: a linked one never sees the strategy; one that recovers the bucket makes a `cache` vault (it does
  so for every strategy); one that joins it (experimental there) publishes a shared root, which the hybrid vault refuses, stops and
  alerts about (`manifest_mirror_shared`), as a mirror does. Nothing leaves the disk meanwhile (`not_published`).
- **Becoming one**: `ops::hybrid::review` / `convert` (ws `sync.hybrid.*`, `vh vault sync hybrid`). The review names a plan, and
  convert takes exactly that (`hybrid_plan_changed`). It proposes "cloud" for an entry with nothing here, "disk" otherwise. One
  transaction with the strategy (`Vault::updateVaultSync(…, also)`), under `holdFiles`, so no file leaves meanwhile. By
  `--sync-strategy hybrid` or `storage.vault.update` only when there is nothing to ask (`hybrid_needs_review`).
- **Leaving it**: to `mirror`/`sync` only with every file on this disk (`hybrid_files_in_cloud`: which, size, cost, room); to
  `cache` always, and what was on disk becomes "Keep on server".
- **Default for new vaults** (`vaults.s3.default_remote_sync_strategy`): falls back to `cache` when the vault's layout isn't
  `opaque_v1`. Vaults recovered from a bucket or made by the S3 gateway's remote cache stay `cache`.
- **In listings**: `store` on every entry, `leaving` on what is stored in the cloud and still here. The console marks top-level
  rows, and says it once above an opened cloud folder. Cache vaults keep `kept`, `vh fs keep` and `vh fs free`.

Tests: `test_hybrid_vaults.cpp`, `test_hybrid_convert.cpp`, `web/tests/e2e/hybrid.spec.ts`, `vhh drill hybrid`.
Known gap: a folder moved out of a cloud entry has no mark of its own while its files aren't here; they have one.
