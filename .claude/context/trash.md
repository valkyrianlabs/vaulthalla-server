# The trash

Migration 209. A deleted or replaced file waits in its vault's trash for a time, on this server and in every bucket, and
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
  At the end `hasObjectToDelete` asks the bucket (one HEAD per path-named delete) whether the object there is still this
  file's, because the index can be older than what another client put there; if it isn't, it stays and the index is corrected.
- Whose object it is, path-named (`isObjectOf`): `files_trashed.remote_etag` notes the object at the delete: its ETag; before a
  listing gave one (every own upload) `iv:<generation>` or `hash:<content hash>` of what was sent; null when nothing was there.
  It is the object's own identity, not the file's: a file edited after its upload has a newer generation than its object.
  An object that doesn't match is somebody else's; one that can't be compared is, when it is from after the delete.
- An upload whose name still has archived content only the bucket has waits, and its error says how to go on.
- The layout migration (`migrate-layout`) re-seals what waits in the bucket only like a live file's object, under the trashed
  file's uid also when the name is in use (`giveToTrashed`), indexes it and moves the row to the new generation. One it can't
  read stops the migration before the cutover.
- What sync takes away (`cause` sync) sends no DELETE when the index has no object, and stays out of the manifest: another
  writer's root had it gone already. A Purge by another writer turns our row into such a one (`Trash::keepHere`).
- Two writers of one bucket describe a trashed file in the same words, the head's: when, by whom, from where
  (`ManifestApply::adoptTrashRecord`; `trashed_by_name` holds the other server's account). Otherwise each would publish its own
  words over the other's in turn while the file waits. The wait itself (`held_since`) stays each server's own.

## Repeated saves

`thin_trashed_saves`, run in the transaction of each trash row a program made: when the row before it was a program's too and
came less than an hour after the one before that, it goes (`superseded`). So one an hour and the newest stay, at most about 26
a day per path. What a person does (console, `vh`, Desktop, uploads) is never thinned.

## Replaced content (migration 210)

- When a content takes another's place, `recovery::local::versions::retain` keeps the old one: as a version where local
  versioning is on, else as a trash row (`trash::Replaced`). Every writer goes through it. The row has `content_of` (the file's
  uid) and no `object_uid`: no object is its own, manifests and linked servers don't see it, and passes delete nothing for it
  in a bucket (`Trash::finishContent` ends it).
- When only the bucket had the old content, the row has no blob until the file's next upload would take the object's place;
  `keepBeforeOverwrite` fetches it first, and so does the layout migration (`fetchReplaced`). In a bucket that keeps object
  versions there is no row then: the bucket holds it.
- Restored, it becomes a file of its own beside the one that goes on (new uid, sealed anew), or with `in_place` goes back
  into it through `Filesystem::createFile`, whose own old content is kept in turn. `in_place` needs Overwrite.
- What a person confirmed (`asked`: console, Desktop, a restore) and what sync replaces are never thinned; the rest follows
  "Repeated saves".
- `content_facts` (`vault::facts`): per sealed generation a fingerprint of the plain content and the file's own modification
  date. The fingerprint is keyed BLAKE2b under a key from the vault key, over the generation and the content's BLAKE2b-256, so
  the database doesn't even show which files are equal. Rows without one (older contents) are "not known", never "different".
- `fs.replace.check` (`ops::replace`) answers what the window says. A client sends the digest of its file only where
  `comparable` says a content of that size is known; whether it is the same is told only to who may read the file. `older`
  compares the two files' own dates and is false when either isn't known. It never uses the time of an upload.
- The console asks once per upload (`web/src/features/files/upload/replace.ts`), sends `if_match` + `confirmed`, and falls back
  to refusing taken names when the check can't be had. Share links are not asked: shares never replace.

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
When the copy becomes this server's own vault (take over, switch, detach), `Trash::takeCharge` sets the time the other server
had (from the mirrored vault document) and gives what waits all of it again.

## Tests

`TrashTest` (`test_trash.cpp`), `ReplaceTest` (`test_replace.cpp`), `web/tests/e2e/{trash,replace}.spec.ts`, the trash cases in `VaultBucketsTest`, `ManifestApplyDb`, `Mirror*DbTest`,
`models_trash.cpp`, `web/src/models/trash.test.ts`. In a test, `versioned::trashTimeIsOver(vault)` ends every wait.
