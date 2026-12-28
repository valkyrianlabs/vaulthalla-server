# Smart versioning: changes made outside Vaulthalla

Decided by Cooper 2026-12-26. Operator docs: `docs/vaults/sync.md` "Smart Versioning". Schema: migration 214. Builds on the rule for
bucket vaults (`bucket-rule.md`) and on the trash (`trash.md`), where the content itself waits.

**A vault that decides by time alone (`auto`) and keeps no versions keeps the previous version when something changes in its bucket
that Vaulthalla didn't do, until somebody decides which one stays, or the room is needed.** Nobody is asked before: the vault
follows its bucket at once.

## Parts

| Part | Where |
|---|---|
| Which vaults (`keeps`), what a pass records (`Recording`), the bucket's version before ours goes over it (`keepTheirs`), upkeep and notices (`tick`) | `sync::outside` (`sync/Outside.*`) |
| Tables `outside_event`, `outside_change`, `files_trashed.outside` | `db::query::sync::OutsideChange` |
| Who may see and decide; bringing back | `ops::outside` (`ops/Outside.*`); ws `sync.outside.*`, `vh vault sync outside`, the Sync page are adapters |
| What gives way when room is needed | `trash/Room.cpp` (`Reserve::undecided`) |

## How it holds together

- **Secured before replaced, in one transaction.** `bucket_change::follow` opens a `Recording`; `trash::Hold`/`trash::Replaced` put the
  content into the store first and add their row in the transaction of the change, where `Recording::kept` writes the
  `outside_change` too. If that can't be written, the file isn't replaced and the next pass tries again.
- **An event** is what one bucket had changed with less than an hour in between, a day at most (`eventFor`). A file has one open change:
  another outside change adds a version "in between" and leaves `mine` alone. What was saved here in between becomes `mine`.
- **Whose content the file has**: `theirs_source` is the generation the bucket's version got here (`holdsTheirs`), and after a stop
  before that was noted, the baseline's ETag says it.
- **Both changed and ours is later**: `keepTheirs` runs from `bucket_change::beforeOverwrite`, asks the bucket (HEAD) and fetches its
  version, if it fits into the limit, the disk isn't low and the budget allows it. Else it is `not_fetched` and only listed. A
  broken connection makes the upload wait.
- **Undecided rows** (`Trash::kUndecided`) have no end of time, count for none of the trash's limits and are left out of "empty all".
  Everywhere else they count as free space (`trash::roomFor`). When room is needed they go after the ordinary trash: versions in
  between first, then the oldest events. `lost = let_go` says so, and the file stays as it is. What a restore is reading stays
  (`trash::Reading`).
- **The limit** (`vaults.smart_versioning.limit_gb`, 25 GB, all vaults together; 0 is off): `settle()` takes the versions in
  between out of events that don't fit (they get the trash's 24-hour window instead: a program may rewrite one object all day), and
  gives those that still don't an end 24 h after their last change, counted within the event's one day. `hold` lifts that. An event
  that fitted isn't pushed out by a later one.
- **Vaults nobody can decide about**: a deleted vault's events are left out everywhere until it is restored (`openEvents`). When a vault
  loses its bucket, or another server takes charge of it, its changes are over and what was kept gets the 24-hour window (`reconcile`).
- **Deciding** (`ops::outside::decide`): one caller at a time per event (`Busy`, else Conflict), 20 s per call, then `left`. All of an event
  leaves out files saved here again since. What a decision replaces goes to the trash, and so does what was kept, for the trash's
  own time from then on. Using the trash itself counts as a decision (`reconcile`).
- **What a decision lets go pushes nothing out of the trash**: it goes before what people deleted (`Held::decided`, `reserveOf`). An event
  says before the click what of it fits (`trash::roomForDecided`, `trash_room_bytes`), and what keeping it longer takes and leaves
  (`kept_bytes`, `free_bytes`).
- **Telling**: `pressing()` (large, with an end, or let go) feeds health `system.storage.outside_changes`, `vh status` and the console's banner;
  `tick()` (every 30 s, `RetentionService`) sends the operator notice at once, at half the time and an hour before the end. No
  file's name in any of them. Small events are only on the Sync page.

## Known limits

- Vaults with several buckets: an event belongs to the bucket the change came from.
- Encrypted buckets (`opaque_v1`, every hybrid vault) have no outside changes: there this server puts back what is damaged.
- A server that joined the vault (`vh vault join`) works through Vaulthalla: what it does comes through `vault_manifest::Applier`, never
  through `follow()`, so there is no event and no alarm (test `ManifestApplyDb.WhatAnotherWriterDoesIsNoChangeMadeOutside`).
- A file only the bucket had (`cache`) has nothing to keep: `not_here`.

Tests: `core/tests/unit/test_outside_changes.cpp` (whole passes against `VersionedBucket`).
