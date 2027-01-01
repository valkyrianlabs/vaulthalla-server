# Bucket vaults: one rule

Decided by Cooper 2026-12-26; replaces what each strategy did on its own. Operator docs: `docs/vaults/sync.md` "When The Bucket
Changes". Schema: migration 211.

**One side changed since the last sync: the other follows. No baseline: only here is uploaded, only there is taken in, an unknown
object is never deleted. Both changed: the conflict setting.** Which kind of bucket it is decides how that applies:

| Layout | Who decides |
|---|---|
| readable names (`transparent`; `path_v0` for old vaults with encrypted content) | the rule: `ReadablePlan` in `core/src/sync/Planner.cpp` |
| `opaque_v1` (every hybrid) | this server: a missing or unreadable object is damage and put back; without a copy here it is recorded in `file_lost`; foreign objects follow `foreign_objects` |
| several buckets, or another server that writes to it | `planForOneOfSeveral`; the manifest applier (`design/sync/manifest-applier.md`) |
| `opaque_v1` that was ahead of a server restored from a backup | the same applier, until nothing is open (`Cloud::mergingAhead`, `design/sync/restored-server.md`): what differs is newer there and no damage |

There are three strategies: `hybrid`, `cache`, `mirror`. `sync` is an old name of `mirror` (migration 215): read everywhere
(`strategyFromString`, `config.yaml`, ws, `vh`), written and offered nowhere. `soleWriter()`: hybrid refuses a second server.

**A server that joined** (`vh vault join`, experimental; encrypted only): with `mirror` and `cache` its changes apply here,
deletions included. The strategy is each server's own: a shared root doesn't carry it (`Manifest::collect`), and one from an older
server is ignored (`ManifestApply::setVault`). What the other server trashed keeps the cause `deleted`, as both manifests describe
it, and has `files_trashed.elsewhere`: with that it waits like cause `sync` (24 h, outside the limits:
`kInSyncWindow`). What it erased or replaced has the cause `sync`. None of this is an event of `bucket_change` or a change made outside (`outside-changes.md`). Joining is told for a
week (`remote_manifest_state.joined_at`, health `system.storage.server_joined`, `SyncBucketStatus.server_joined_at`). Every
strategy stops at a root that this server isn't a writer of (`manifest_superseded`) and at one under its own node id that it didn't
publish (`bucket_ahead`: restored from a backup, or a copy of its database). A producer that isn't among the writers its root names is one that left
(`vh vault leave`), so that is no reason to stop.

## Where things are

- **What the bucket caused goes through one place**: `sync::bucket_change::follow(engine, Change)` (`sync/BucketChange.*`), called
  by `sync::tasks::Follow`. It has the previous file, the object and the pass (`run_uuid`). It asks the bucket first (HEAD; a removal
  needs a 404), puts the previous content into the trash (`trash::Hold` / `trash::Replaced`, cause `sync`) or a version, and answers
  Followed, PutBack or Later. Anything that has to act on such a change belongs there. `Change::event` is the same for everything one
  check found (`Cloud::eventOf`: the pass, how many files here it concerns, `large()`). Where this server's version goes over somebody
  else's (`Action::overrules`), `bucket_change::beforeOverwrite` is called on the uploading thread first: it writes the audit
  line and lets smart versioning fetch their version (`outside-changes.md`). A file that didn't fit is no part of the event of that pass.
- **What the rule remembers**: `db::query::sync::BucketRule`: `sync_sent` (written before each upload, so that one that was cut off
  and arrives later is known as ours; `vh-published`/`vh-removed` for a restored server), `sync_left` (the object at a file's former
  name), `sync_not_taken` (and why), `vault_remote.listed_at/stopped_at/unsent_*`. `sync_file_baseline.object_key` says where the
  object was that both sides agreed on.
- **Noticing**: `Cloud::listingDue`: hourly up to `kListedHourlyUpTo` objects, daily above, `rsync.list_every_seconds` overrides, not while
  event-driven sync is in order. Costs come out of the pass's request budget.
- **Nor does anything else act on what a pass only remembers**: the object under a file's former name is asked about (HEAD) before
  it is deleted (`sync/tasks/Delete.cpp`), and what is taken in replaces only the content the plan knew here (`expectedSourceId`).
  Otherwise the pass stalls or leaves it, and the next one decides.
- **Uploads never go over something unseen**: `storage::Over{etag}` (`storage/Over.hpp`): If-Match, or a HEAD first where the provider
  has no conditional writes. A lost race is `Later`, not a failure.
- **A server that died in the middle of a pass**: the baselines are written per upload, the index at the end of the pass, so a baseline may be
  newer than the index (`Baseline::after_index`). `Cloud::learnUnindexed` asks the bucket for those (HEAD, up to half the budget) before anything
  is planned. Without it they read as deleted there by somebody. An index the bucket's own copy is behind of (object counts differ) is
  published again.
- **Another bucket**: known objects are gone and the vault's own index too (`remote_manifest::INDEX_V1_KEY`, or an encrypted
  bucket's manifest root). `Cloud::stopSyncing` sets `stopped_at`, throws `SyncStalled`, removes nothing, and records what only that
  bucket had as lost (`file_lost`), so that it is named before anybody decides. No path may write the index into such a bucket: it would
  make it look like the vault's.
  - Readable: `Cloud::requireSameBucket(plan)`; `Remote::publishRemoteIndexManifest*` HEAD first.
  - Encrypted: `Cloud::lookAtEncryptedBucket`, at the start of a pass that finds no usable root (`Remote::manifestGone`), or for an event
    about a missing object. It lists the bucket, which nothing else does there. All objects are there: only the root is damaged and is
    written again, with the layout hint and the recovery envelopes that are missing (`Remote::writeRootAgain`). A publish by itself
    replaces a missing root without a word (vl-vaultfmt), so `Remote::requireRoot` stops it before it writes (`s3::RootGone`, through
    `ManifestStore::watchRoot`). Of several buckets only the one concerned stops.
  - `ops::bucket_rule::resend` → `Rule::startOver`: forgets the index, and for readable names the baselines. An encrypted one keeps them, so
    that objects that are there all the same aren't sent again, and the chain's position: `remote_manifest_state.etag` NULL beside a
    `root_sha256` means "starts over" (`Remote::manifestStartsOver`). A root in it that the vault's keys don't open is another vault's:
    nothing is written (`bucket_unknown`).
  - Leaving it: `ops::vault_remote::detach` runs in place (`remote::detach::Mode::InPlace`), without a request to the bucket. What was lost
    leaves the vault and is listed; files that are only there, but not lost, refuse it (`files_in_bucket`).
- **Fits**: `ReadablePlan::fit`: smallest first, within `trash::roomFor` and what is left of the budget. The rest is `sync_not_taken`.
  Keys no file can have never enter the index: `filesFromS3XML(xml, odd*)` separates them (`isPlainKey`).
- **A pass never reports success while files stay unsent because of the rule**: it is STALLED with the reason
  (`tally.held`), health `system.storage.files_unsent`.
- **Never sent**: `rsync.tell_unsent`, set by the migration for mirrors that weren't `keep_local`; the first pass counts, says so
  (`unsent_*`, health `system.storage.never_sent` for a week), then uploads.
- **A server restored from a backup**: `Remote::notePublishedSince` reads the bucket's index, which is newer than the database. Our own
  later uploads are taken in, and our own later deletions go to the trash, also under `keep_local`.
- **Interfaces**: `ops::bucket_rule`, ws `sync.bucket.get/resend`, `vh vault sync bucket`, console `features/vaults/sync/BucketStatus`,
  capability `sync.bucket_rule`.

## The 24-hour window

`trash::kSyncWindow`: what cause `sync` or another server put into the trash stays max(trash time, 24 h). Whatever people delete stays an hour or more in every vault with a bucket (`trash::kFloor`). No limit on
the trash's size counts it for that day (`Trash::countedBytes`), and it makes no room for anything (`Reserve::bySync`). Only a full
disk ends it (`Disk::full()`, below `disk.keep_free`), after everything else, and `system.storage.low_disk` tells. While the disk is
low and only such content is left, sync brings in nothing more (`whyNoRoomForSync`).

## Known limits

- Deleted here and changed there since: comes back as a new file, under every setting.
- Changed here and deleted there under `ask`: uploaded without asking.
- `auto` compares the provider's `Last-Modified`, corrected by its `Date` header, with the file's time here. A tie goes to this server.
- A local winner overwrites the bucket's version without fetching it first, unless smart versioning keeps it (`outside-changes.md`).
- `opaque_v1`: objects that go missing beside an intact root are only noticed by a listing (`vh vault sync reconcile`) or an event, as before.

Tests: `core/tests/unit/test_bucket_rule.cpp` (whole passes against `VersionedBucket`), `test_sync_conflicts.cpp` (`ask`),
`test_encrypted_bucket.cpp` (an emptied encrypted bucket), `test_mirror_and_sync.cpp` (both names, readable, encrypted and with a server that joined or didn't).
