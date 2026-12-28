# The trash

Migration 209. A deleted or replaced file waits in its vault's trash for a time, on this server and in every bucket, and
can be restored until then. Before it, `Local::removeTrashedFiles` purged every row in the next pass, whatever its age.

Principle for open questions: **Vaulthalla never destroys the last copy it holds on its own. People can.** So the limits below
(size, low disk) may end what a person deleted, whom the question told, and what sync took away within a day only on a full disk (`bucket-rule.md`).

## Parts

| Part | Where |
|---|---|
| Rows and their states | `db::query::fs::Trash`, `db::query::fs::File::{markFileAsTrashed,Trashing}` |
| Into the trash (content linked into the recovery store, row in the delete's transaction) | `trash::Hold` (`trash/Hold.*`), and the keep time (`keepOf`) |
| Out of it: time, content nobody has, objects in buckets | `trash::{expire,empty,hasObjectToDelete,keepBeforeOverwrite}` (`trash/Purge.*`) |
| How much of the disk it may take, and what goes early | `trash::{disk,limitsOf,makeRoomInTrash,keepWithinLimits,requireRoomForSync,makeRoom,roomFor,makeRoomOnDisk}` (`trash/Room.*`) |
| The server's settings, as they are now | `config::Registry::trash()` |
| Back into the tree | `trash::{sourceOf,restore}` (`trash/Restore.*`) |
| The one authorizing boundary | `ops::trash` (`ops/Trash.*`); ws `trash.*`, `vh trash`, console `features/trash` are adapters |

## States of a `files_trashed` row

waiting (`deleted_at`, `emptied_at` NULL) → emptied (`emptied_at`, `emptied_why` time/person/room (the vault's quota)/disk (low or full)/size/superseded/missing: not
restorable, its blob freed, buckets still to be cleaned by passes) → gone (`deleted_at`; trigger `vh_trash_ended` drops
`blob_id`). `held_since` runs the clock: the delete, the upgrade (backfill), or a deleted vault's restore
(`Trash::restartWait`). `trashed_at` stays the delete's time. `cause` is deleted, replaced or sync; `by_program` marks what
the mount and the S3 gateway did.

`auditing.files_trashed.retention_days` is only how long records of *gone* files are kept, and never was a waiting time.

A row whose content nobody holds is ended (`missing`), not retried in every pass and not offered (`trash::whereabouts`). A
local vault's passes never ended a row before 209 (`tasks::Delete` type LOCAL only removes the file, which the delete itself had
removed already, and nothing set `deleted_at`), so 209 ends every open row of a vault without a bucket. In an S3 vault every
readable bucket is asked by HEAD first (`endMissing`, 50 a pass); one that doesn't answer hasn't said no.

## Settings

`trash.*` in `config.yaml`: `keep` (24h), `max_size` (5% of the disk), `low_space` (10% of the disk).

- `Registry::trash()` is the only way to read them: it takes a hand edit of the file into account within seconds (its mtime,
  looked at every 5 s), so nothing needs a restart. They are not in the `settings.get`/`settings.update` document, because a
  change has to say first what goes: `trash.server.set` (`vh trash server`, Settings > Trash) does.
- Per vault: `vault_recovery_policy.trash_keep_seconds` and `trash_max_bytes`; null follows the server live. 0: no trash. What
  sync took away has a time of its own, `trash::kSyncWindow` (24 h) at least (`bucket-rule.md`). It ends at the next pass after it.
- What ends files needs `trash_keep_less` and a `data.destroy` step-up, and says how many files and bytes.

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
  A pass puts what it sent into the index only when it ends, which can take hours; a file deleted meanwhile gets its object
  noted then (`Remote::recordOwnUpload` → `Trash::noteObject`). Without that an empty file, or one changed since, whose
  generation isn't its object's, came back in a `sync` vault and its object stayed for good.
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
  `keepBeforeOverwrite` fetches it first, and so do the layout migration (`fetchReplaced`) and the end of the file's own row in
  the trash (`keepBeforeDelete`: while the content can't come here, the object stays and the pass goes on). In a bucket that keeps object
  versions there is no row then: the bucket holds it.
- Restored, it becomes a file of its own beside the one that goes on (new uid, sealed anew), or with `in_place` goes back
  into it through `Filesystem::createFile`, whose own old content is kept in turn. `in_place` needs Overwrite, and is refused
  (`not_kept`) when what the file holds now could be kept nowhere (`NewFileContext::must_keep`).
- What a person confirmed (`asked`: console, Desktop, a restore) and what sync replaces are never thinned; the rest follows
  "Repeated saves".
- The size limit and the low disk count it like any other content (`Replaced::stage` → `makeRoomInTrash`). One that is larger
  than the trash may be isn't kept, and the window says so before (`too_large`).
- `content_facts` (`vault::facts`): per sealed generation a fingerprint of the plain content and the file's own modification
  date. The fingerprint is keyed BLAKE2b under a key from the vault key, over the generation and the content's BLAKE2b-256, so
  the database doesn't even show which files are equal. Rows without one (older contents) are "not known", never "different".
  **Decided by Cooper 2026-12-26: keyed BLAKE2b, tied to the vault's key and bound to each sealed copy** (not HMAC-SHA-256, not
  without a fingerprint). The decision covers this one use. The options are in vaulthalla-server#661.
- `fs.replace.check` (`ops::replace`) answers what the window says. A client sends the digest of its file only where
  `comparable` says a content of that size is known; whether it is the same is told only to who may read the file. `older`
  compares the two files' own dates and is false when either isn't known. It never uses the time of an upload.
- The console asks once per upload (`web/src/features/files/upload/replace.ts`), sends `if_match` + `confirmed`, and falls back
  to refusing taken names when the check can't be had. Share links are not asked: shares never replace.
- `trash::WhenReplaced` says per file what would become of its content. Versions keep only what is on this disk: a file that is
  only in the bucket goes the trash's way in a versioned vault too (unless the bucket keeps object versions), and is asked about.
- An upload of more than 1000 files is checked in parts; the client keeps the free names of all parts apart and says the least.
- Nobody is asked where versions keep the content, nor who said "don't ask me again" (`users.ask_before_replace`,
  `fs.replace.ask.*`; Cooper: no prompts that destroy the experience). That choice leans on the trash, so `Report::ask` is true
  again where the trash can't keep something (off, or too large), until they say it for that vault as well
  (`replace_unasked`, migration 216; `fs.replace.ask.set` with a `vault_id`). When the trash can keep things again, the mark is
  ignored, not deleted. Wanting the question again ends both; `fs.replace.ask.get` lists the vaults (those the person can open),
  so each can be switched back on alone. Without a question the client acts as for "Replace" and writes what it did into the
  transfer's line (`doneText`).

## Size and low disk (`trash/Room.*`)

What the trash takes here is what only the trash keeps (`Trash::hereBytes`; content a snapshot or version keeps too isn't its).
Buckets have no size limit: they follow the time, and their figure is shown.

- **Size**: the vault's own limit, and the server's for all vaults together. `makeRoomInTrash` runs before content goes in
  (`Hold::stage`), `keepWithinLimits` with every pass. `TooLarge`: the content isn't kept, and the row ends at once (`size`)
  unless a bucket has it (`Hold::endIfNowhere`). `ops::trash::check` told whoever deletes it before, in the server's words.
- **Low disk**: while less than `low_space` is free, every pass lets the oldest go, whatever their time and the trash's size,
  as much as is missing. One round a pass, and what it freed isn't freed again for a minute while the disk doesn't show it yet
  (`stillComing`): some file systems give space back later, and a loop would empty everything. A linked server's vault has no
  trash jobs of its own, so its pass calls `keepWithinLimits` alone (`Local::processSharedOps`). `disk()` measures the real disk below `paths::getBackingPath()`, never a quota.
- **Order**: copies of content that is somewhere else too (a bucket, proven: index row verified, same generation, readable; or
  the server in charge of a mirrored vault), whose files stay restorable. Then whole entries, oldest first, of any vault.
- **What needs no room, or no last copy's room**: content that a snapshot or version keeps isn't weighed at all
  (`needsNoRoom`). Content that is somewhere else too makes room only from other such copies, and else isn't kept here: its row
  waits in its bucket, or with the server in charge.
- **Deleted vaults** that can still be restored have no engine, but their trash counts and gives way like any other.
- **Outside of it**: `cause` sync, younger than `kSyncWindow` (24 h): not counted by `max_size` (`Trash::countedBytes`) and never
  freed for a quota or a write. On a full disk (`Disk::full()`) it goes last, just enough that something can be written again. While
  the disk is low and nothing else is left to go, downloads don't start (`whyNoRoomForSync`).
- **A write that doesn't fit** (`Engine::freeSpaceFor`) frees in the same order, but only when that is enough for it; `roomFor`
  answers without freeing (plans). A quota frees only from its own vault, a full disk from every vault on it.

**The disk's reserve** (`storage/DiskSpace.*`, `disk.keep_free`, default min(5 GB, 5%)): what always stays free. Every writer
of new bytes asks it: `Engine::freeSpace` (the least of quota and disk), `Filesystem::createFile` (throws `storage::disk::Full`,
ENOSPC; the S3 gateway answers 507), the mount's create and write, multipart parts, fetches from a bucket, a mirror's background
contents (one that doesn't fit holds up nothing behind it) and an open of one that hasn't arrived (`Reason::NoSpace`), the
opaque lane (503 busy, which every key owner retries), and the space checks of offers. All but the background ones let the
trash give way first. What was accepted is finished whatever the disk has left (`NewFileContext::accepted`: a mount's
unsaved changes, an upload's commit), so an upload asks for its staged and its sealed copy when it begins (`Engine::takes`).
The S3 gateway stages a body before it knows whose it is: that may use half of the reserve (`disk::fitsStaged`), and is refused
by the announced length. Visitors of a share link get no figures (`whyNoRoom` is for accounts). Most programs save by emptying a
file and writing it anew, so `WorkingCopyHooks::emptying` refuses O_TRUNC and a truncate to nothing while the file is whole, when
what it holds wouldn't fit again. Where a write is refused later in such a save (`writeRefused`), the copy is never sealed over
the file: close and fsync say the error, and the last release drops it (found by the upgrade rehearsal, stage `full-disk`). Nothing that deletes or
restores from this disk asks. `Engine::MIN_FREE_SPACE` (10 MB) is only a quota's remainder now. A sync pass whose downloads don't fit is STALLED
with the reason while it is the disk that is short, not failed (a full quota is a failure); the planner refuses the whole plan then, uploads included.

`setDiskForTesting` gives tests a disk. The DB suites always have one of 1 TB that is half free: a developer's machine with
less than a tenth free would empty the trash under them.

## Mirrored vaults

The server in charge decides. Its `purge` and `restore` arrive by the log; a held copy never expires here, its
content is the first to go when room is needed (a restore fetches it from that server again), and `ops::trash` refuses to change it (`read_only`, `managed_by`). The housekeeping columns are this
server's own: they write no log row, and pass the held-vault backstop under `Log::markMirrorLocal`.
When the copy becomes this server's own vault (take over, switch, detach), `Trash::takeCharge` sets the time the other server
had (from the mirrored vault document) and gives what waits all of it again.

## Tests

`TrashTest` (`test_trash.cpp`), `ReplaceTest` (`test_replace.cpp`), `web/tests/e2e/{trash,replace}.spec.ts`, the trash cases in `VaultBucketsTest`, `ManifestApplyDb`, `Mirror*DbTest`,
`models_trash.cpp`, `web/src/models/trash.test.ts`. In a test, `versioned::trashTimeIsOver(vault)` ends every wait.
