# One vault, several buckets (AWS S3 and Backblaze B2), tiers beside it, and keep on disk

Status: slices 1a (section 2, migration 203), 1b (sections 2 "Engine" and 3 "Sync pass and jobs"), 2a (the engine,
sync and refusals of a vault with several buckets, migration 204), 2b (the commands) and 3 (taking a bucket away,
recovery from each), 4 (key rotation) and 5 (section 5: keep on disk, freeing and the limit, migration 205) are
implemented, from the CLI and over the WebSocket API. Everything else is design. Section 1 describes v1.40.0
(688cca76, 2026-12-22) before slice 1a, with that commit's line numbers. Claims not verified by running are marked
**(unchecked)**. The rules for equal remotes are in `design/storage/remotes.md`.
Words: a **remote** is one bucket of a vault (key, bucket, tier, all state about that bucket). The CLI already says
`vh vault remote …`.

## 0. Verdict on "one primary plus additional upstreams"

Most of it holds: the local catalogue is the truth, each bucket has its own state, uploads are independent, reads go to
what is readable now, and only proven copies allow freeing disk. One part should change.

**There should be no primary.** `design/storage/remotes.md` records the decision of 2026-11-25: remotes are equal, each
is kept complete, and any one alone recovers the vault. The code does not need a primary either. A primary
would add a second kind of remote, a promotion operation and a special case in recovery, exactly where a failure hurts.

What this design changed from the first version of `remotes.md` (which now says the same):

| At first | Here | Why |
| --- | --- | --- |
| Breaking contract change | Additive only | Protocol v1 is frozen as a baseline |
| A change made directly in one bucket reaches the others | v1 takes encrypted `opaque_v1` vaults only, where nobody edits a bucket by hand | Removes bucket-against-bucket conflicts from v1. The rule stands for transparent vaults later |
| Release a local copy when `min_holders` remotes hold it | All remotes hold it **and** one can be read at once | An archived copy is not a working copy |
| Tier per remote | Tier per remote **and** per directory | Migration 202 came after it |
| Every table re-keyed in one step | Only the tables a second bucket needs; the rest stay per vault while their feature is refused | Smaller first change |

## 1. What exists, and what assumes one bucket

### Already right, nothing to change

- A sealed object names its vault, object uid, key version and salt, never a bucket. The same bytes can go to any
  bucket. Key envelopes too. Only the **manifest** is per bucket: it carries the provider's ETags, version ids and
  publish mode.
- Reading back an opaque object is one GET, checked against the `files` row (`core/src/storage/CloudRemoteRead.cpp:265`).
  The bucket plays no part in the check.
- "Remote only" just means the backing file does not exist. Freeing disk needs no state change in `files`.
- A manifest entry may lack an object (`core/src/db/query/vault/Recover.cpp:254`), and recovery reports missing objects
  (`core/src/ops/VaultRecover.cpp:908-925`).
- `upstream_bucket` and protection locks are per bucket. The price ledger stores a provider key.

### Group A. Mechanical: 14 tables, 192 references in 33 source files

These tables get a `remote_id`. Counts are table references in SQL text.

| Table (migration) | Refs | Table | Refs |
| --- | --- | --- | --- |
| `s3` (`020_vaults.sql:60`, `vault_id` is the primary key) | 35 | `vault_key_envelope` (127) | 17 |
| `remote_object_index` (086) | 41 | `sync_file_baseline` (107, one row per file) | 9 |
| `remote_manifest_state` (086) | 16 | `upstream_object_version` (111) | 20 |
| `remote_manifest_root` (125) | 6 | `vault_upstream_usage_daily` (111) | 4 |
| `remote_manifest_gc` (137) | 3 | `vault_remote_access` (140) | 5 |
| `remote_manifest_base` (145) | 7 | `directory_storage_tier` (202) | 4 |
| `remote_manifest_pending` (147) | 4 | `sync_event` (050) | 21 |

Largest files: `db/query/sync/Manifest.cpp` 29, `db/preparedStatements/sync/base.cpp` 25,
`preparedStatements/recovery/provider.cpp` 16.

### Group B. Single handles in the engine: 126 call sites, plus 40 casts in 32 files

`core/include/storage/CloudEngine.hpp` holds one key, controller, provider profile, tier, manifest service and
"publish pending" flag. 94 files name `CloudEngine`. Uses of the single handles: `s3Provider_->` 47, `contentTier*` 20,
`s3ProviderProfile()` 18, `s3Controller()` 12, `s3ApiKey()` 7, `manifestV2()` 7, `writeCapability()` 6,
`resolvedStorageTier()` 5, `bucketKeepsVersions()` 4. Another 40 casts reach the bucket through `S3Vault`. Removing the
single accessors makes the compiler list them all.

### Group C. The meaning changes: 13 places, each needs a rule and a test

| # | Where | Assumption today |
| --- | --- | --- |
| 1 | `sync/Controller.cpp:213-225,244` | One task and one running pass per vault |
| 2 | `sync/Planner.cpp:83-103` | Local row and no object means upload; `CloudEngine::upload` (`CloudEngine.cpp:188`) then throws if the file is not on disk |
| 3 | `sync/Planner.cpp:238-241` | `mirror` + `keep_remote` deletes whatever the bucket lacks. **Against a bucket still being filled this deletes the vault's files** |
| 4 | `sync/Local.cpp:524` | Trash is finished after one bucket's DELETE and one manifest publish |
| 5 | `sync/Local.cpp:404,466` | At-rest repair and key rotation run inside the bucket's pass |
| 6 | `sync/rotation/Rotation.cpp` `rotateRemoteObject`, `rotation/Runtime.cpp:97` | A file not on disk is rotated in one bucket, with the whole object in memory |
| 7 | `CloudRemoteRead.cpp:215-265` | One place to read from; one failure backoff per file |
| 8 | `CloudEngine.cpp:908` `firstArchived`; `ops/FsRestore.cpp:247` | Archived in the bucket means unreadable |
| 9 | `CloudEngine.cpp:1392-1421` | A directory's tier id belongs to the one provider |
| 10 | `db/query/sync/Manifest.cpp:331,514` | The manifest is collected from the vault's only object index |
| 11 | `storage/RemoteAccess.cpp` | The access gate is per vault |
| 12 | `sync/Cloud.cpp:324` | A pass's price check uses the vault's one provider |
| 13 | `vault/Retention.cpp:74-110` | Deleting a vault with `delete_upstream` empties one bucket |

### Group D. Left per vault and refused with a second remote: 19 tables

Local version backlog (`file_versions.upstream_state`, 59 mentions in 16 files), `vault_recovery_policy`, bucket events
(3 tables), attach and detach (4), layout migration (2), managed storage and cloud recovery (2), several writers in one
bucket (5), `sync_conflicts`.

### Group E. Contract and screens

Scalar `api_key_id`, `bucket` or tier appear in 6 contract model files and 5 ws files (`core/usage/src/contract/`:
`models/{vaults,keys,upstream,stats,recovery,s3gateway}.cpp`, `ws/{vaults,keys,upstream,apikeys,s3gateway}.cpp`). 71 console
files mention a bucket, key or tier; that is an upper bound, since many belong to the S3 gateway. Desktop's client is
generated.

## 2. Model and schema

```
                      local catalogue (PostgreSQL) and local disk
                       /                                      \
              pass, index, manifest chain            pass, index, manifest chain
                     AWS bucket                              B2 bucket
```

Remotes never talk to each other. Each has its own complete manifest chain, envelopes, tier settings, access gate,
health and usage.

### Migration 203: remotes (implemented)

```sql
vault_remote (
  id               serial primary key,
  vault_id         integer not null references vault on delete cascade,
  api_key_id       integer not null references api_keys on delete restrict,
  bucket           text not null,
  storage_tier_id  text,
  manifest_publish text,                      -- conditional | version_log
  bucket_probe     jsonb,
  unique (api_key_id, bucket), unique (vault_id, id))
create unique index vault_remote_one_per_vault on vault_remote (vault_id);   -- migration 204 drops it
```

Migration 204 adds what only several remotes need: `name` ("aws", "b2"; unique per vault), `read_rank` (null =
automatic), `state` (filling, active, paused, removing), `added_at` and `active_at`; and `remote_object_index.verified`
(section 3, "Write"). An existing remote is `active` and has its provider's short name.

- `s3` keeps `encrypt_upstream` and `storage_layout`. The five bucket columns move.
- `on delete restrict` as `s3` has since migration 099: a key in use can't be deleted, and a remote never vanishes.
- `unique (api_key_id, bucket)` does not catch one bucket reached through two keys. Adding also compares
  `BucketIdentity{provider, account, bucket}`, as the protection check does (`Retention.cpp:91-92`).
- Group A tables gain `remote_id` and **keep `vault_id`**, with a foreign key on `(vault_id, remote_id)`.
  `directory_storage_tier` has no `vault_id` (its directory names the vault) and refers to the remote alone.
- What describes the bucket as it is now has `remote_id not null` and goes with the remote. Three tables are the
  vault's history, so their `remote_id` is nullable: `upstream_object_version` (a retired key must stay while a version
  sealed under it may exist in a detached bucket), `vault_upstream_usage_daily` (an attach sends requests before its
  cutover makes the remote) and `sync_event` (a local vault has passes too). Their foreign key has no delete action:
  removing a remote first hands these rows to the vault (`Remote::remove`), and a remote that is still named can't go.
- Questions about the whole vault keep asking by `vault_id`, above all "is this key version still used?" (`111:279`,
  `db/query/vault/Key.cpp:339-342`).
- New keys: `remote_object_index (remote_id, object_key)`, manifest tables by remote, `sync_file_baseline (file_id,
  remote_id)`, `directory_storage_tier (directory_id, remote_id)`, `upstream_object_version (remote_id, object_key,
  version_id)`, `vault_upstream_usage_daily (vault_id, coalesce(remote_id, 0), day)`. The "supersede" statement
  (`provider.cpp`) is limited to one remote, or a B2 upload would mark the AWS version as replaced.
- `vault_key_envelope` stays per vault and unchanged (the same bytes everywhere).
- Migration 204 adds `remote_key_envelope (remote_id, kid, written_at)`, which bucket has an envelope, and
  `trash_remote_purge (trash_id, remote_id, purged_at)`, which bucket has deleted a trashed file's object
  (`purged_at` null) and then published that. With one remote both only repeat what `vault_key_envelope` and
  `files_trashed` say, and no trash row is written.
- Queries take a `RemoteRef{vault_id, id}`, so passing a vault id where a bucket is meant doesn't compile.

### Existing vaults

One transaction: one `vault_remote` row per `s3` row, `remote_id` filled in every table, keys swapped,
old columns dropped. No object is rewritten, no bucket is contacted, no manifest is republished: the recorded root,
epoch and pending publish carry over, so the next publish continues the same chain. The migration counts rows before
and after and rolls back on a difference. There is no downgrade; a database dump before the upgrade is the way back.
The one kind of row not carried over is `remote_manifest_pending` of a vault that was detached earlier: detach used to
leave it behind, and the publish it names went to a bucket the vault no longer has.

A vault that is mid-attach has no remote until the cutover makes one. A detach removes the remote; attaching again makes
a new one with a new id. The versions known from before the detach stay the vault's and are never marked gone, so key
retirement errs on the side of keeping a key. Changing a remote's key or bucket edits its row and keeps its id.

### Engine

`CloudEngine` keeps what belongs to the vault: keys, one hydrate per file, the read order. A new `storage::Remote` holds
what belongs to one bucket: key, controller, provider profile, tier, directory tiers, probe, request budget, access gate,
manifest service and "publish pending". `CloudEngine` offers `remotes()` and `remote(id)`, and no "default remote".
Whatever needs both the vault and a bucket (an upload seals with the vault's key; a download writes the vault's file)
stays on the engine and takes a `Remote`.

`onlyRemote()` throws unless there is exactly one, and so does `vault::remotes::requireSingle(vault, what)`, the one
check the operations of these two groups start with. Both throw `vault::remotes::Several`, an `ops::Refused` with the
code `several_remotes_unsupported`, so every surface answers with the same code and sentence. The callers are the list
of what a second remote still needs:

- Refused with a second remote (group D): the local version backlog, provider versions and restore, recovery cost,
  bucket events, scoped passes, attach and detach, layout migration, managed storage, several writers, read grants.
- Refused with a second remote for now: a key salvage (see "Key rotation"), and retention with bucket deletion and
  deleting a vault with its buckets.
- Changing the key or bucket of one of several: not planned as a change (3 removes one, `remote add` adds one).

What acts on one bucket names it through `vault::remotes::resolve`, the one place that decides which is meant: a name,
an id, or a bucket. Without one the only remote is taken, and several are refused with `remote_required` and their
names; nothing falls back to the first.

The other way around, `vault::remotes::requireAddable` refuses a second remote to a vault that uses one of them.

`S3Vault::remotes` holds the rows in the order they were added; what shows one bucket (`api_key_id`, `bucket`,
`storage_tier`) shows the first.

Reads go through `CloudEngine::readSources`, which decides which remotes can serve a file and in what order, and
`readFrom`, which tries them: the next one when one fails, the first failure when all do. A failed hydrate is remembered
per file and remote.

## 3. Behaviour

**v1 allows** several remotes on encrypted `opaque_v1` vaults with one writer, strategy `cache`, `sync`, or `mirror`
with `keep_local`, at most four remotes.

### Write

The file is sealed once, locally. Each remote's pass uploads those same bytes. State per file per remote comes from
existing rows, not a new column: `current` (its index names the file's generation), `behind` (an older generation),
`pending` (none yet). Every upload compares the provider's ETag with the MD5 of what was sent
(`storage/s3/ETagProof.hpp`), and the result is stored as `verified` with the index row; it stays true while the ETag is
the same. A wrong ETag fails the upload where it is known to be a checksum, in one PUT and in parts: AWS, R2 and
Backblaze B2 (its multipart ETags were compared with real objects on 2026-12-22), unless the object is encrypted with a
KMS or customer key. Elsewhere it is "unproven", not a failure. Section 5 builds on it.

A large file does not hit the pass's PUT limit: multipart uploads carry their own (`storage/s3/multipart.cpp:33`).

### Read

1. The local copy.
2. Remotes whose copy is the file's **current generation** and readable now, by `read_rank`; if unset, lowest catalogue
   egress price first, then the order added. On failure, the next. The failure backoff becomes per file and remote.
3. An archived copy is never requested automatically. Whether a restore of it has finished is asked (one HEAD, remembered
   for two minutes) only when nothing else can serve the file.

A remote whose price is not known comes after those with one. If a readable copy exists but its remote is down, paused
or over budget, the answer is "temporarily unavailable", even if another bucket has an archived copy. Saying "archived"
would invite a restore that costs money and is not needed.

### Delete

A user's delete goes to every remote, as today. **Two buckets do not protect against your own delete**; trash, snapshots
and provider versions do. A file waits in the trash for the vault's time (`.claude/context/trash.md`); until then its
object stays in every bucket. After that it can't be restored any more, and the trash finishes when every remote has
deleted its object and published. A remote that is down holds up only its own part, and the others are not asked again. A deleted object in AWS may still bill its minimum storage time; that is unchanged.

### Sync pass and jobs

One pass per remote, with its own lease, timing, request budget and event row, so a B2 outage never stops AWS. The
existing vault lease (`Controller.cpp:213`) becomes the exclusive one: it waits for all remote passes and is used by
rotation, at-rest repair, detach, restore and tier apply. These run once per vault, not once per pass.

Nobody waits for a lease on a pool thread: every request for one is answered at once, and a refused caller tries again.
Two rules keep that fair:

- An exclusive caller that was refused leaves a mark. For 30 seconds no further remote pass starts beside a running
  one, so the vault runs out of passes. Without it, overlapping passes could keep a detach out for ever.
- The local maintenance (at-rest repair, trash, rotation) is part of a regular pass today, not a job with a timer. It
  stays there: the pass that finds it due while nothing else runs takes the exclusive lease, does it, and turns the
  lease into its remote's. Beside a running pass it stays due and the pass runs without it. It is due once per round
  of the remotes' passes; with one remote that is every pass, as before.

Maintenance speaks to every bucket: the trash is deleted and published in each. The pass's own remote pays from the
pass's request budget and the others from one of their own. An event-scoped pass and the event applier hold the
exclusive lease (events are refused with a second remote).

### Changes in a bucket, and conflicts

In v1 no one may change a bucket directly, so there is no bucket-against-bucket conflict.

- The manifest chain decides. A foreign or forked root stops **that remote** and alerts, as today
  (`sync/vault_manifest/Service.cpp:312`).
- An object that is missing or altered in one bucket is **damage**, never a delete. It is uploaded again from disk, or
  from another remote that is readable now. It is reported.
- "Local row, no object, not on disk" (group C2) becomes: fetch from another readable remote to a temporary file, check
  it, upload, delete the temporary file (`Cloud::relay`). One at a time, after a price and disk-space check, the small
  files first, and never more in a pass than its request budget allows. If the only copies are archived the file is
  counted as "waiting for a restore".

### Envelopes

A recovery envelope is wrapped once and written to the first bucket that takes it. Every other bucket gets a copy, byte
for byte and checked against its name, at the start of its next pass (`envelopes::copyMissing`); a pass that lacks none
asks nothing. A bucket's manifest names the envelopes that bucket holds.

### Adding a remote: `vh vault remote add`

Reuses attach's checks: bucket empty, probe, lock (`RemoteAttach.cpp:1554`), envelopes (`:620`), estimate (`:780`),
sample read-back (`:953`), full listing (`:996`), manifest load-back (`:1077`).

1. Show an estimate: files on disk to upload, files that must first be **downloaded from another bucket** (that costs
   egress), files that are only archived. Nothing starts without confirmation.
2. State `filling`. The ordinary passes upload, resume after a restart and respect budgets. The vault stays in use.
3. The pass that finds nothing pending does what attach does before its cutover (`remotes::finishFilling`): the full
   listing must show every object as it was stored and nothing foreign, the envelopes are there, the manifest loads back
   and names every file, and what no checksum proved is read back, with a sample of the rest (at most 1 GiB). Then
   `active`. An object that is missing is sent again and the remote keeps filling. A file waiting for a restore keeps it
   filling too. A file larger than a pass may download is fetched or read back alone in its pass, or the fill would never
   end; its bytes were in the estimate. Afterwards the limit holds for every file.

Without `--yes` (ws: `start`) step 1 is all that happens: the new bucket is listed, and nothing is written in it or in
the database. The capability probe writes, so it runs after the confirmation, and the step-up is asked for then. Prices
are list prices without any free tier, and monthly storage is not in them.

`remote remove` undoes an add and leaves the bucket as it is.

### Settings and pausing: `vh vault remote set`

The same permissions as a detach, without a step-up: nothing here sends data anywhere new. The read rank is 0 to 1000 or
"auto" (by price). A tier holds for what is uploaded from then on; `vh fs tier apply` rewrites the rest.

A **paused** remote gets no request at all, not even a HEAD. The access gate enforces it
(`remote_access::follow`; every metered request passes the gate), so it holds for whatever asks the bucket. What was
set as its access stays as it was. The rule for everything else is that nothing is lost and nothing is hidden:

- Its uploads and deletes wait. A pass that is running stops sending and ends as stalled, "the remote was paused", and
  its manifest is not published. A large file on its way stops at its next part and is sent again from the start later;
  the one request that still goes out takes back the parts already sent, which the provider would bill. The other
  remotes' passes go on; pausing does not swap the engine under them.
- Emptying the trash, by its time or by hand, ends the files at once here and in the other buckets; the paused bucket
  deletes its objects when it is resumed.
- Files are read from the other buckets. One that only the paused bucket has in readable form is "temporarily
  unavailable", never "archived" (the rule in section 4).
- It counts as not holding a file (section 5).
- `vh status` names it with the restricted remotes, and the server is `degraded` for as long as it is paused: a second
  copy that no longer follows is something an operator must see.
- Resuming brings it back to `filling` or `active`, whichever it was, and starts its pass.

The only remote of a vault may be paused too. A pass that ends after its remote was paused never makes it active.

### Removing a remote: `vh vault remote remove`

Stops its passes and forgets its state. **The bucket is left as it is.** Refused while any file, or any older version
still tracked, has its only copy there; `--fetch-first` brings those files to disk through detach's existing hydrate
step. Refused if the remaining copies would all be archived, unless confirmed by name. The last remote goes through the
existing `detach`, and `detach` with several remotes says "remove down to one first".

As built (slice 3): a removal is a detach of one remote. It uses detach's row, states, service, vault lease, resume, abort
and audit (`vault::remote::detach`, `Row::removal`), and differs in three places: only the files no other remote holds are
held and verified on this disk, the envelopes stay where the other buckets have them, and the cutover deletes the one
`vault_remote` row while the vault stays an S3 vault. Rules it settles:

- Without `--confirm <vault>` it only reports. `--archived-ok` (ws `archived_ok`) is the second confirmation, for files not
  on disk whose other bucket copies are all archived. A file is counted only if the remote being removed has a readable
  copy: otherwise removing it changes nothing. A restored copy counts as archived, since it expires.
- The remote is read-only from the confirmation on (`RemoteState::Removing`, `remote_access::follow`): a pass under way
  stops sending, and multipart parts already sent are taken back, as for a pause. After the cutover the gate stays closed
  for whatever still holds the old remote. With nothing to fetch, no request goes to the bucket at all.
- A file on disk that no other bucket has yet is allowed, after its local copy authenticated: it would be the only one.
- Trash: a file that can still be restored and whose content is only there blocks the removal, until its time is over, it is
  restored or it is deleted for good. Files that waited only for this bucket's deletion are finished at the cutover.
- `file_versions` replayed to a bucket without a kept local blob count as only copies. Versions merely seen in a bucket's
  history (`upstream_object_version`) don't: with several buckets they are no recovery points.
- With one bucket left that is still filling, `keep_remote` for a mirror stays refused until it is full, since it would
  delete local files the bucket lacks.

### Key rotation

- File on disk: today's order is kept (seal beside the file, upload, commit the row, rename). With several remotes, one
  remote gets the new generation before the commit (`CloudEngine::storeOrder`: one that can be read at once before an
  archive, a full one before a filling one, then the read order), and the rest follow in their passes. If it refuses, the next
  one is tried.
- File not on disk: fetched from a readable remote **to disk, not memory**, re-sealed into a second file, then the same. One
  at a time, after the files that are on disk. All `opaque_v1` vaults do this, also with one bucket; the older layouts keep
  the way through memory.
- If the file could be read somewhere, the new generation goes to a remote that can be read at once. With none, the file
  waits: otherwise its only current copy would be an archived one.
- A stop between the upload and the commit costs no second upload. The index row that is on the new key already is taken
  up; if even that was not written, the object's own header says so. This is sound because a row on an older key means that
  nobody wrote the file since.
- A remote that is behind stays consistent: its manifest names the old generation **and its key version**, and its old
  envelopes stay.
- **The rotation of a vault with several remotes ends when no remote uses an older key** (`vault::remotes::olderKeyUse`),
  whatever its state: by its index rows (one known only from a listing counts as old unless it is proven current), its
  trashed files that it hasn't deleted yet, and the root of its last manifest. Until then both keys stay loaded, `remote add`
  and a second rotation are refused, and an export carries both. With one remote the end is where it was.
- After the end the old key row stays sealed in the database, as before. An export and the envelopes cover every version
  that an index row or a manifest object of any remote still names (`Key::bucketKeyVersions`), since unchanged manifest
  segments keep the key they were sealed under. Those are the ones without a rotated file: folders, links and empty files.
  Whoever has the old key and access to the bucket can still read those names after a rotation. To end that, vl-vaultfmt's
  publisher (`manifest/Publisher.cpp`) must reuse only segments sealed under the current key.
- Pausing is allowed during a rotation and keeps it open. `remote remove` is allowed too: it counts only copies of the
  current generation, checks this server's copies again under the exclusive lease, and removes no key. Removing a paused
  remote is how a rotation ends that would wait for it. Adding one, and detaching the vault, wait for the end.
- Rotation rewrites the archived AWS copy too, which can mean an early-deletion charge. `vh vault keys rotate` shows the
  uploads and downloads per remote, the archived bytes that are replaced and what waits for a restore, and starts with
  `--yes`. Only vaults with several remotes or archived objects are asked; others start at once.
- Files that must be fetched go smallest first. One larger than what is left of the pass's request budget waits for the next
  pass. With several remotes, a file larger than the whole budget goes alone, one per pass; with one remote it waits until
  the budget is raised, and holds up no other file.
- `key salvage` stays refused with several remotes. It works with supplied keys that nothing vouches for, reads whole
  objects into memory, and would have to decide per remote which copy such a key may open.

### Recovery

`vh vault recover` from either bucket works as today, with no format change. Each chain names exactly what its bucket
holds. If the bucket used was behind, the result is the vault as of that bucket's last publish, and the command says
when that was (`published_at`). Where the chosen bucket's content is archived, recovery restores the tree and marks those
files archived. Proven from the AWS-like and the B2-like bucket alone (`VaultBucketsRecoveryTest.*`).

**A kit's checkpoints.** A chain position is of one bucket. `vault.keys.status` gives every bucket's (`bucket_checkpoints`),
and a kit pins them all, each with its bucket's name and provider host. A recovery compares the bucket it reads from with that
bucket's position only; a bucket the kit doesn't list is recovered as "freshness unverified". The position without a bucket's
name (`checkpoint`, all that older kits have) is given only while the vault has one bucket. What a recovery makes of each kind
of kit, and why, is in `design/encryption/03-metadata-recovery.md` §4.5 and §5.3 (`VaultBucketsKitTest.*`).

After recovering from B2, reconnecting the AWS bucket that already holds this vault's objects needs "rejoin": match its
objects by uid and ETag instead of uploading 1 TB again. `add` refuses a non-empty bucket, so nothing is overwritten
meanwhile. Rejoin is slice 7; the refusal says that connecting such a bucket again isn't possible yet.

### Budgets and prices

Request budgets and usage are per remote. A vault's money limit covers the sum. Price policies by provider work already.
A provider without a price blocks only its own remote. A relay between buckets is charged to both: download on one,
upload on the other.

### The rest

| Area | With several remotes |
| --- | --- |
| S3 gateway on the vault | Works. Writes land locally; reads use the read order |
| Read-only or no-access gate | Per remote. With two remotes the command must name one or say `--all`; the status shows each |
| `vault sync` | Every remote's pass, or that of `--remote`. `info` and `dry-run` show every remote (`dry-run --remote` one), `reconcile` and `inventory` need a name |
| Storage probe, cost estimate over ws | One remote, which must be named |
| Deleting the vault | Leaves every bucket, and the plan names them all. Emptying one means removing the others first |
| Linked servers | The core runs all remotes; the linked server never touches a bucket. No change |
| Opaque copies on another server | Already refused for `cache` vaults (`mirror/opaque/Offer.cpp:159`) |
| Bucket protection | Per bucket already |

### What v1 refuses, plainly

1. Transparent and `path_v0` vaults, and layout migration, with more than one remote.
2. `mirror` with any policy but `keep_local`. `keep_remote` deletes local files a bucket lacks, and the others never
   upload them, so a new bucket would not fill (`sync/model/RemotePolicy.cpp:240-270`).
3. Vaults shared by several servers through one bucket (`vh vault join`).
4. Bucket events. Passes run on their interval.
5. Provider-versioning recovery and the local version backlog. Local snapshots keep working.
6. Vaulthalla-managed storage as one of several remotes.
7. A second remote on the same bucket, or on a bucket that is not empty.
8. Deleting the vault **with** its buckets. Deleting the vault and leaving the buckets works, and so does removing all
   but one and deleting the vault with that one. Emptying several named buckets at once was planned for slice 3 and left
   out: the choice is one flag on the deletion, and the purge works from "the" bucket of a deleted vault, so it needs a
   table of buckets per deletion through the purge, retention, both surfaces and the contract.
9. Changing the bucket or key through the old single fields (`remote_required`).

Each is refused both ways: adding a remote to such a vault, and turning the feature on for a vault with two.

## 4. AWS tiers beside B2

A tier belongs to a directory **on one remote**. `vh fs tier set` without `--remote` applies when exactly one remote's
provider has tiers. B2 has none, so today's commands keep working on an AWS + B2 vault. No tier is ever set by default.

One rule covers the table. **A file counts as archived only when it is not on disk, no remote has or should have a
readable current copy, and at least one has an archived copy.**

| Where | A readable copy exists (B2) | No readable copy anywhere |
| --- | --- | --- |
| Console, share links | Works; read from B2 | `409 content_archived`. A folder download is refused if any file in it is in this case |
| Direct download links | Works | The "archived" page |
| `vh fs get` | Works | Fails and names the storage class and the remote |
| Mounted vault | Opens after the fetch from B2 | `ENODATA` |
| S3 gateway | `200` | `403 InvalidObjectState` |
| AI agents | Works | Content unavailable, without the class |
| Sync | The AWS pass needs no download. Uploads and deletes as usual | Skipped and counted. A new remote's fill counts it as waiting |
| Sync conflicts | None arise in v1 | None arise in v1 |
| Key rotation | Rotates through B2; the AWS copy is then rewritten | Keeps the old key until restored |
| Snapshots, copies to another server | Fetched from B2 and included | Skipped and reported |
| Moving off the bucket | Removing AWS: allowed, B2 holds everything. Removing B2: named confirmation, since only archived copies remain. Detach of the last remote fetches everything | Stops at the first archived file |

If B2 should have the file but is down, column two becomes "temporarily unavailable" (`503`, `EIO`), not "archived".

Further rules:

- `vh fs restore` acts on the remote that holds the archived copy. If a readable copy exists, it says so and asks for no
  restore unless `--remote` is given. If files at the path are archived in different buckets, it asks for a name.
- A restored copy is readable only until its restore expires. It serves reads, and never counts as the readable copy
  that allows freeing disk.
- `vh fs tier apply` rewrites on one remote, keeps its 1,000-object limit (`ops/FsTier.hpp`) and shows the cost first.
- A repair or rewrite of an object uses the tier its directory asks for on that remote.
- Vaulthalla's own objects (manifests, envelopes) never take a storage class (`storage/s3/policy.cpp:71-81`). Unchanged.

## 5. Keep on disk, and freeing disk

Implemented (slice 5). `vault::local_space::Decider` (`core/include/vault/LocalSpace.hpp`) is the one place that decides
whether a copy may go and the only one that deletes it; `ops::fs::local` has the commands. Where it differs from what was
planned, the text below says so.

Before it `cache` never freed a file: once fetched or written, a live file stays. A 1 TB archive therefore does not fit on a
1 TB disk. Two features are needed together: freeing space, and pins that say what must stay. Pins are useless without
the first.

This is about the **server's** disk. Finder's "Keep Downloaded" is about the Mac's. Both appear in Desktop, so labels
must say "Keep on server".

### Pins

- `local_pin (entry_id primary key references fs_entry on delete cascade, keep boolean)`. A file or directory. The
  nearest setting wins, so one folder inside a kept folder can be let go. It follows renames, like tiers.
- Setting a pin fetches what is missing, after an estimate and a disk-space check. If it does not fit, it is refused
  with the numbers. Archived-only files are listed, never restored automatically.
- "Keep" matters in `cache`, and below a folder that is only in the bucket. Elsewhere everything is on disk; the command says so.
- A file that is kept but not on disk (moved into a kept folder after it was freed) is not fetched in the background; `show`
  says so and `set --yes` fetches it. A file that replaces a kept one by a rename, as editors save, takes over its pin.
- Pins beat the size limit. If they exceed it, the limit is reported as not met and nothing pinned is freed.

### Only in the bucket

The third setting (migration 210), beside "keep" and the vault's own behaviour. `local_pin` has it as `bucket_only`; the
nearest setting at or above a file holds, as before. It overrides the vault's strategy for what stays on this disk and for
nothing else: direction, deletion and conflicts stay the vault's. A sync policy per folder was the alternative and was
dropped, since the need is only about room on the server's disk.

- **Which vaults.** `cache` and `sync` as they are, `mirror` with `keep_local`. `mirror` with `keep_remote` makes this disk equal
  to the bucket, so a freed file would be a download in every pass; it is refused with that reason. So are the lasting reasons
  of rule 1 below (no bucket, readable names, a linked server, local versioning). `local_space::behaviourOf` and
  `bucketOnlyRefusal` decide.
- **The agreement to archived copies** is given with the setting, once, and recorded with it (`archived_ok_at`,
  `archived_ok_by`). It lifts rule 3 below for that setting and nothing else. Without it (the tier became an archive later)
  files stay, with the reason `archived_not_agreed`.
- **Who frees.** `vault::local_space::Mover`, one thread for the server, after each pass, whenever a running pass has recorded
  finished uploads, and every 15 minutes. One vault at a time in turns of at most ten minutes, and it reads at 64 MiB/s at most,
  as hashing hundreds of gigabytes would otherwise starve a disk that others share. All rules below hold, each file is
  checked again right before its unlink, and what can't go is asked again later. Its requests are counted apart from the pass.
- **Grace.** An opened file stays for 24 hours after its last use (`file_local_use`), one that was fetched while only archived
  copies are left for 7 days, which is what `vh fs restore` asks a provider for by default. A person's `vh fs free` doesn't wait.
- **Previews first.** Posters, probes and photo details are made before the unlink (reason `previews` while they are; not waited
  for longer than five minutes per file, and not at all where the helper isn't installed).
- **The planner** (`sync/Planner.cpp`, `isOnlyInTheBucket`) plans nothing for a file without local bytes whose object the index
  still names: no upload, no download, no delete of the object, in every strategy and policy. An object that is gone or was
  replaced is recorded in `file_lost` and reported by health (`system.storage.files_lost`, an error).
- **Clearing it** downloads nothing. "Keep on server" does.

### Freeing space

- Off by default. The operator sets a limit per vault (`local_limit_bytes`), or frees a path by hand (`vh fs free`).
- Over the limit, the least recently used files go first. There is no per-file use record today
  (`cache_index.last_accessed` is for previews), so `file_local_use (file_id, last_used_at)` is added, written at most
  once an hour per file.
- The limit is enforced at the end of a sync pass that has the vault's maintenance in it, for at most two minutes per pass.
  *Changed:* fetching a file that would exceed the limit does not free others first. A read or write never waits for
  proofs that hash other files and ask every bucket; the next pass frees. If the disk is full, the fetch fails with
  `fetch_no_space` before it starts.
- The background never downloads anything to prove a copy. A file whose proof failed is looked at again after a day, or
  once its content changed.

### When a local copy may go

All must hold, checked again under `Filesystem::contentWriteMutex` (`core/include/fs/Filesystem.hpp:186`) just before
the unlink:

1. Strategy `cache`, or the file is set to "Only in the bucket"; not a linked server's copy, and not copied to one from this disk (mirror or opaque copy: the peer is
   served from the local bytes); layout `opaque_v1` (under path-named layouts other programs change the objects, and a
   rename needs the bytes); local versioning off (it takes the earlier version from this disk on an overwrite); the file
   is not pinned.
2. **Every** remote holds the current generation and has published a manifest naming it. A remote still `filling` or
   `paused`, or whose access is anything but full, counts as not holding it.
3. **At least one of them is readable now**, not archived and not temporarily restored; or somebody agreed to archived copies
   for this path or with its setting.
4. A fresh HEAD on every remote (*changed:* by key also on B2, as that is what a read asks for), before and after the bytes on
   disk were hashed, gives the size and ETag computed from the bytes on disk. This
   also proves files uploaded before this feature. Where an ETag is not an MD5, that copy must have been read back and
   checked once; if it is archived and cannot be, the file stays.
5. The bytes on disk authenticate as the row's generation, whole. A damaged local file is not freed; it is kept and logged,
   since nothing repairs it from a bucket yet.
6. Not open, and no pending upload, rotation, conflict, version backlog, or remote being added or removed.

The unlink is the last step and touches nothing in the database that a crash could leave wrong. If a snapshot hard-links
the file, freeing it gains no space; the report says so and the file is skipped.

**Archive-only copies.** With AWS alone in Deep Archive, rule 3 fails and the file stays on disk, however full it is.
`vh fs free --archived-ok --confirm <vault>` overrides rule 3 for one path. It names the restore wait and cost first.
No automatic process ever uses it; the setting "Only in the bucket" has an agreement of its own.

### Limits to state openly

- Opening a freed 23 GB file fetches all of it before the first byte, since the whole object is authenticated. Reading
  part of a remote file is a separate feature.
- Anything that reads every file on the mount (a backup tool, a virus scanner, `grep -r`) fetches everything. The price
  check is the brake. Video posters, probes and photo details, which come with looking at a folder, are never made from a
  freed file (`preview/render/Service.cpp`, `preview/derive/Queue.cpp` `fetchFor`). A transcode or a converted model is
  somebody opening the file, and fetches it.

### Surfaces

- CLI: `vh fs keep set|clear|show <vault> <path>`, `vh fs bucket-only <vault> <path> [--archived-ok --confirm <vault>]`, `vh fs free <vault> <path> [--yes]` (a dry run without `--yes`),
  `vh vault update <vault> --local-limit 700G|off`.
- Console (6a) and Desktop: per item, a mark for "In the buckets only", "set to go, still here" and "Kept on this server", a
  state per bucket, one choice of "The vault's setting", "Keep on server" and "Only in the bucket", and "Free server space". Per vault: a disk-use bar with kept, freeable and not freeable (with the reason).
- Permission: pins, freeing and limits need what changing a tier needs (vault Edit). A fetch also needs sync Trigger.
  All audited.

## 6. CLI and wire contract (additive)

Existing fields and commands stay. `Vault.api_key_id`, `bucket` and `storage_tier` carry the remote that was there first,
documented as "see `remotes`". New fields are optional.

| Kind | Added |
| --- | --- |
| `Vault` | `remotes[]`: id, name, api_key_id, provider, bucket, storage_tier, publish, state, read_rank, access, last pass, pending files and bytes, last error. `local_limit_bytes`, `local_bytes` |
| File entry | `on_disk`, `kept`, `remotes[]` with id, state (`current`, `behind`, `pending`, `missing`), `verified`, `archive` |
| ws commands | `vault.remote.add`, `.list`, `.set` (2b), `.remove` (3); `fs.keep.set`, `.clear`, `.show`; `fs.free`; `fs.local.status`, `fs.local.job.get`, `.stop` |
| Optional `remote_id` | `storage.vault.sync`, `vault.remote.status`, `vault.storage.probe`, `pricing.budget.preflight`. The access gate, tiers and restores have no ws command |
| New codes | `remote_required`, `remote_not_found`, `several_remotes_unsupported`, `last_remote`, `only_copy`, `only_archived_copies`, `fetch_no_space`, `fetch_budget`, `not_releasable` (with reasons), `local_job_running`, `local_job_not_running` |
| Step-up | `vault.remote.add` and `.remove` as `attach` and `detach` have today (`ws/stepup.cpp:29-31`) |

```
vh vault remote add <vault> --api-key b2-main --bucket family-b2 [--name b2] [--storage-tier <tier>] [--yes]
vh vault remote list <vault>
vh vault remote set <vault> b2 --read-rank 1|auto | --pause | --resume | --tier <tier>
vh vault remote access <vault> --set <mode> [--remote b2 | --all]
vh vault remote remove <vault> b2 [--fetch-first] [--archived-ok] --confirm <vault>
vh vault sync <vault> [--remote b2]
vh fs tier set <vault> <path> <tier> [--remote aws]
vh fs restore <vault> <path> [--remote aws]
```

`--remote` takes a name, id or bucket, in that order, and is never needed with one remote. A name of digits only is
refused, since it would read as an id. Over ws a remote is named by id alone. An old client that changes the bucket of a
vault with two remotes gets `remote_required`, not a guess; one that sends the first bucket's values unchanged is not
refused.

## 7. Slices

File counts are estimates from section 1, tests not included.

| # | Slice | Result | Files |
| --- | --- | --- | --- |
| 1a (done) | Migration 203 and queries take a remote. One remote enforced | No visible change | ~45 |
| 1b (done) | `storage::Remote`; accessors removed; pass per remote; exclusive vault lease | No visible change | ~60 |
| 2a (done) | Migration 204; fill and relay; read order; the rule in section 4; trash, envelopes, budgets and tiers per remote; upload proof; every v1 refusal | No visible change | ~70 |
| 2b (done) | `remote add`, `list`, `set`; every command about one bucket names it; pausing | A working AWS + B2 vault from the CLI | ~60 |
| 3 (done) | `remote remove`; recovery proven from each bucket. Left out: deleting a vault with several named buckets | Can be undone | ~45 |
| 4 (done) | Rotation through disk and across remotes, with an estimate first. Left out: key salvage with several remotes | Keys can be rotated | ~30 |
| 5 (done) | Pins, freeing, limit, use record, previews respect freed files | The archive can exceed the disk | ~30 |
| 6 | Console panes (6a done: what stays on this disk), then Desktop | Usable without the CLI | ~25 and ~15 |
| 7 | As needed: rejoin a bucket, folders that skip a bucket, events, provider versions (and B2's rule for hidden files, set by hand until then), transparent vaults | | each separate |

**The smallest first slice that gives a working AWS + B2 vault is 1a + 1b + 2.** 1a, 1b and 2a ship on their own, so a
regression there has one cause. There is no honest shortcut: a second bucket sharing today's index rows would overwrite
the first bucket's record of what it holds. Two separate vaults with the same files avoid the work, but have different
keys and uids, double the disk use and cannot stand in for each other.

Contract fields land with the slice that fills them, so slice 6 is screens only, with one exception: downloading for
`fs.keep.set` and freeing with `fs.free` ran inside the ws request, on one of the server's few connection threads. Since 6a
they are jobs (`ops/FsLocalJobs.hpp`): the request answers at once, `fs.local.job.get` says how far the vault's job is, and
`fs.local.job.stop` ends it after the file it is at. A vault has one at a time, a run of `vh` included. The job is in memory
only: a restart ends it, leaves nothing half done, and whoever wants the rest starts it again. A shutdown waits for no
download. A small Desktop "add a second bucket" sheet can move into slice 2 if the feature should be usable from there first. Slices 3 and 4 should ship with 2 or
right after: a vault that cannot rotate its key is acceptable only briefly.

## 8. Tests

Injected clocks, in-process fakes, no real waits or child processes. Two fake buckets: one AWS-like (conditional PUT,
archive classes), one B2-like (version log, `501` on conditional PUT).

**Slice 1**
- Migration on a database with one-bucket vaults in every state: mid-attach, pending manifest publish, trash waiting,
  soft-deleted vault. Row counts equal; the next publish continues the same epoch.
- With one remote, the recorded request sequence of a pass is identical before and after.
- Deleting an API key used by any remote is refused.

**Slice 2**
- Same sealed bytes in both buckets. Each chain alone rebuilds the tree.
- One bucket fails at each step: the other finishes, and the first catches up.
- Object missing in A: repaired from disk; repaired from B when not on disk; never deletes the file.
- Reads: rank, fallback, skipping an older generation, archived never requested, down is not archived.
- Every row of the section 4 table, both columns.
- Trash: one bucket down, then back. No restore after the file's time is over.
- A B2 upload does not mark an AWS version replaced.
- Every refusal, in both directions.

**Slices 3 to 5**
- Remove refused with an only copy; the bucket is untouched afterwards (zero requests that write).
- Rotation interrupted at each existing step (`rotation::Step`) with two remotes; memory stays bounded.
- Freeing: one test per rule in section 5 that breaks only that rule and proves the file stays. A write racing the
  unlink. A crash before and after it. Oldest first with an injected clock. Pins win.

**Opt-in live tests, one per real boundary**, buckets named `vh-test-*` and always deleted:
1. AWS and B2 together: add, upload small files and one multipart file, delete the local copy, read from B2, recover
   from each bucket into an empty database.
2. AWS with a small object in Deep Archive beside B2: read is served by B2, and no restore is requested. (Deep Archive
   bills at least 180 days even after deletion; a few bytes, but not zero.)
3. Whether each provider's ETag for single and multipart uploads equals the computed one, encryption settings included
   (AWS and R2 document it; B2 measured for single PUTs and multipart; **unchecked: R2 multipart live**).

Before release: the 1a migration on a copy of a real server's database, on the dev machine.

## 9. Open decisions

**1. May a folder be left out of one of the buckets?**
This would change the 2026-11-25 decision that every remote is complete. It saves the second copy's cost for chosen
folders. The price: that bucket alone no longer recovers everything, and recovery from it lists what is missing.
*Recommendation:* yes, as a later addition (slice 7), set per folder and shown clearly.
*By default:* every bucket gets everything.

**2. May a file leave the server's disk when its only bucket copy is archived?**
Reading it again then means a restore of hours to days, and a fee.
*Recommendation:* only by explicit command for a named path, never automatically.
*By default:* it stays on disk. With AWS Deep Archive and no B2 copy, the disk is not relieved.

**3. Should the server free disk space by itself?**
*Recommendation:* only after the operator sets a size limit for that vault. The least recently used files that are safely in all
buckets go first, and pinned files never go.
*By default:* off, as today.

Not decided here, because they are the operator's: which tier, which folders, which buckets, and when to upload. Nothing in this
design sets or suggests them. The estimate shows costs before each step. One fact that may matter for timing: adding
the second bucket while the files are still on disk costs only the upload; adding it later means downloading from the
first bucket, and restoring whatever is archived there.

## Main risks

1. **Migration 203** changes keys in 14 tables under live vaults. Mitigation: one transaction, count checks, no feature
   attached, rehearsal on a real copy.
2. **A path that still thinks "the bucket"** after slice 1. Mitigation: no default accessor, so it does not compile, and
   the 13 places in group C each have a test.
3. **Freeing a file that is not safely stored.** The only step here that removes data. Mitigation: the six rules, the
   fresh HEAD, off by default, and last in order of the backend slices.
4. **Costs from automation**: relay egress, rotation rewriting Deep Archive, programs that read the whole mount.
   Mitigation: estimates first, existing price checks, no automatic restores.
5. **B2 allows one writer only** (no conditional writes). Two servers on one vault's B2 bucket could fork its chain. v1
   refuses shared vaults, and a fork stops only that remote.
