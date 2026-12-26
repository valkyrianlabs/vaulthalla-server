# The trash

Migration 208. A deleted or replaced file waits in its vault's trash for a time, on this server and in every bucket, and
can be restored until then. Before it, `Local::removeTrashedFiles` purged every row in the next pass, whatever its age.

Principle for open questions: **Vaulthalla never destroys the last copy it holds on its own. People can.**

## Parts

| Part | Where |
|---|---|
| Rows and their states | `db::query::fs::Trash`, `db::query::fs::File::{markFileAsTrashed,Trashing}` |
| Into the trash (content linked into the recovery store, row in the delete's transaction) | `trash::Hold` (`trash/Hold.*`), and the keep time (`keepOf`) |
| Out of it: time, low disk, objects in buckets | `trash::{expire,empty,makeRoom,roomFor,makeRoomOnDisk,hasObjectToDelete,keepBeforeOverwrite}` (`trash/Purge.*`) |
| Back into the tree | `trash::{sourceOf,restore}` (`trash/Restore.*`) |
| The one authorizing boundary | `ops::trash` (`ops/Trash.*`); ws `trash.*`, `vh trash`, console `features/trash` are adapters |

## States of a `files_trashed` row

waiting (`deleted_at`, `emptied_at` NULL) → emptied (`emptied_at`, `emptied_why` time/person/room/superseded: not
restorable, its blob freed, buckets still to be cleaned by passes) → gone (`deleted_at`; trigger `vh_trash_ended` drops
`blob_id`). `held_since` runs the clock: the delete, the upgrade (backfill), or a deleted vault's restore
(`Trash::restartWait`). `trashed_at` stays the delete's time. `cause` is deleted, replaced or sync; `by_program` marks what
the mount and the S3 gateway did.

`auditing.files_trashed.retention_days` is only how long records of *gone* files are kept.

## Keep time

`vault_recovery_policy.trash_keep_seconds`, else `trash.keep_hours` (24). Vaults with the strategy `cache` or `sync` keep at
least `trash::kFloor` (1 h) whatever the setting says, since sync itself replaces files there; the others may be shorter or 0
(no trash). It ends at the next pass after it. A shorter time needs `trash_keep_less` and a `data.destroy` step-up.

## Content

- `Hold::stage` links the sealed backing file into the recovery store (`recovery_blob`, deduplicated with snapshots and
  versions by generation), under the content lock, before the row changes. If that fails the delete is refused. A file whose
  bytes only a bucket has gets a row without a blob.
- The trash's reference counts like a version's: `recovery` ref counts, the unreferenced sweep, quota usage (kind `t`), key
  versions still needed (`vaultKeys`), and the last-copy checks of bucket removal and fill.
- An object isn't touched while its file waits. Opaque: `o/<uid>` stays. Path-named: an index row of a waiting file is
  hidden from the planner (`Cloud::hideTrashed`), so it is neither downloaded nor treated as new; before another file is
  uploaded under the name, content only the bucket has is fetched (`keepBeforeOverwrite`; if that fails the upload waits).
  At the end `hasObjectToDelete` asks whether the object there is still this file's.
- What sync takes away (`cause` sync) sends no DELETE when the index has no object, and stays out of the manifest: another
  writer's root had it gone already. A Purge by another writer turns our row into such a one (`Trash::keepHere`).

## Repeated saves

`thin_trashed_saves`, run in the transaction of each trash row a program made: when the row before it was a program's too and
came less than an hour after the one before that, it goes (`superseded`). So one an hour and the newest stay, at most about 26
a day per path. What a person does (console, `vh`, Desktop, uploads) is never thinned.

## Low disk

`Engine::freeSpaceFor(needed)` (uploads, copies, downloads) frees from the trash when a write wouldn't fit; `expire` keeps
min(5 % of the disk, 10 GiB) free. Order: copies a bucket provably holds (index row verified, same generation, readable),
which stay restorable; then whole entries, oldest first, never within their first hour. If everything together isn't enough,
nothing goes: an upload is refused as before, sync waits and says why. `roomFor` answers without freeing (plans). A quota
frees only from its own vault, a full disk from every vault on it.

## Mirrored vaults

The server in charge decides. Its `purge` and `restore` arrive by the log; a held copy always holds content, never expires,
never makes room, and `ops::trash` refuses to change it (`read_only`, `managed_by`). The housekeeping columns are this
server's own: they write no log row, and pass the held-vault backstop under `Log::markMirrorLocal`.

## Tests

`TrashTest` (`test_trash.cpp`), the trash cases in `VaultBucketsTest`, `ManifestApplyDb`, `Mirror*DbTest`,
`models_trash.cpp`, `web/src/models/trash.test.ts`. In a test, `versioned::trashTimeIsOver(vault)` ends every wait.
