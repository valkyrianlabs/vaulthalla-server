# A server restored from an older backup, and its buckets

Status: part 1 (encrypted vaults, `opaque_v1`) is built with this document. Part 2 (clear vaults, `path_v0`) is a
design for review: it changes what a restored server does by itself, so it waits for the maintainer's decision.

A database backup can be restored. A bucket can't be: it has moved on. After a restore the server therefore knows less
than its buckets hold, and what it does next decides whether the newer files survive. The upgrade rehearsal
(`vhh drill upgrade`, stage `late-restore`) measured what 1.43.0 does:

| Vault | What happens to a day's work that had reached the bucket |
| --- | --- |
| clear, `mirror` + `keep_local` | new files are **deleted from the bucket**, changed ones **overwritten** with the restored content |
| clear, `cache` or `sync` + `keep_local` | changed files are overwritten; new ones survive |
| encrypted (`opaque_v1`), every setting | nothing is lost, and nothing syncs again: `manifest_apply_stopped`, "another installation may be publishing under this server's identity", with no way on |

There is one more loss on the way, in every layout: a pass empties the trash (`Local::processSharedOps`) **before** it
looks at the bucket's root or index. A file that lay in the trash at the time of the backup and was taken out again
afterwards has a live object under the same key, and the restored server deletes it. In 1.43.0 the trash is emptied
every pass, so a backup rarely has such rows; with a trash that waits for hours it always may.

## The rule

**A server writes to a bucket only while it knows what the bucket holds.** When the bucket's own record (the manifest
root, or the index of a clear vault) is newer than the one this server remembers, the vault pauses before its first
write to that bucket. Reading goes on: files here open, files that are only in the bucket are fetched, and local changes
wait. The server says what it found in plain words, and a person decides how to go on. Nothing times out into a
decision.

## What the server can and can't know

The bucket's newest root names this server and this vault as its producer, and this server doesn't remember publishing
it (`originOf` in vl-vaultfmt: `OwnUnexplained`). Two situations look like that, and at that moment they are the same
bytes:

1. **Restored:** this server published it, and its database was then set back.
2. **Copied:** another installation runs with a copy of this database (a restored backup or a cloned machine) and is
   publishing.

What tells them apart is time: in the second case the bucket goes on changing while this server only watches. So:

- The first such root is noted (`remote_ahead`, migration 212). Every pass looks again. If the bucket's root has changed
  since, somebody else is writing: `moved_at` is set, the message changes to say so, and the operators are told again.
- Going on is refused while `moved_at` is set, unless the person says that the other server is switched off
  (`--other-server-off`).
- A decision holds for **exactly the root it was made for**. If the bucket changes before the server has acted on it, the
  decision is void and the vault stays paused.
- After going on, this server publishes on top of that root. If another installation is still there after all, it now
  finds a root that names it and that it doesn't remember, and it stops by the same rule. At most one of the two writes
  at any time, and neither overwrites what the other published.

A machine id or a marker file outside the backup could give a hint, but it proves nothing: a restore on new hardware
looks like a copy, and a cloned disk looks like the original. The server doesn't guess.

A third case can't even be read: **the vault's key was rotated after the backup**, so the newest root is sealed with a
version this server doesn't have. Without more care that reads as "no root", or an older root that a versioned bucket keeps
stands in for it, and the server would publish over the newest one. The key version is in the root's clear header, so a root
of this vault under a newer version than the server's current one is recorded too (`key_version`, no epoch) and holds the
bucket, whoever wrote it. The blocker is `manifest_key_missing`; once the key is imported, the root is opened and judged as
above. The session's repair of a version log never deletes such a root version (`RootKeepingStore`). If somebody put a root
there that no key opens, deleting that object from the bucket ends the wait.

## Part 1: encrypted vaults (built)

**Before the first write.** `storage::Remote` compares its recorded root with the bucket's once per start, before a pass
does anything else (`requireKnownState`: trash purge and key rotation included) and before any other write to the bucket
(`requireWrite`). It costs one HEAD per bucket and start; a pass that waits costs one HEAD too. While the bucket is ahead,
the access gate holds the remote read-only (`remote_access::hold`), so the last line in front of every PUT, COPY and DELETE
refuses as well. If the bucket can't be reached, the check is made with the next request that can.

**Going on.** `vh vault remote catch-up <vault>` (ws `vault.remote.catch_up`) asks the bucket and says what was found and
what taking it in would do here: files that come in, change, move, and go. `--confirm <vault name>` decides, with a `keys`
step-up. The next pass, which starts at once, applies the bucket's root as it applies another server's
(`vault_manifest::apply`, manifest-applier.md): a three-way merge with the root this server remembers as the base. So:

- what changed only in the bucket is taken in, deletions included (the restored backup still has those files). What sync
  takes away waits in the trash with its content (`.claude/context/trash.md`), as does a file that is in the trash here and
  gone in the bucket;
- what changed only here since the restore is kept and published next;
- a file whose content changed on both sides is an open conflict **whatever the vault's policy says**
  (`bucket_ahead::merging`), until a pass finds no conflict left and no change waits for an open file: the policy was chosen
  for a server that knows its bucket.
  Names and folders follow the applier's rules (the bucket's win);
- a key version that the backup doesn't have stops it (`manifest_key_missing`); `vh vault keys import` brings it back;
- a root written by a newer Vaulthalla stops it (`manifest_writer_floor`).

The report names these reasons before anyone decides, and refuses a decision that no pass would carry out: access to the
bucket isn't full (`remote_access_limited`), or the vault's sync is off (`sync_disabled`). Without a usable base copy the merge is a union and deletes nothing.

**Nothing left to decide.** If the bucket holds a root this server knows again (someone put the old one back), the row goes
and the vault syncs on.

**Where it shows.** The pass is `stalled` with the reason (`bucket_ahead: …`); `vh vault sync info` and `storage.vault.get`
have it under the manifest (`ahead`); the operators get one alert when it is found and one when the bucket first moves; the
health finding `system.storage.bucket_ahead` lists the vaults that wait. Agents can't decide it: the command isn't in their
catalog and refuses them.

**Several buckets on one vault.** Each bucket is compared and decided on its own. The second one usually has nothing left
to take in.

**What it doesn't cover.**

- Two installations that both run all the time notice each other at the next pass, not before the next write: a server
  that was already running has asked its bucket at its start. Up to one pass of the second server's trash purge can fall
  into that gap, as before.
- A backup made while a bucket was waiting brings that row back. The bucket then usually has another root than the row says,
  and the server reports another installation although there is none. That errs on the safe side; `--other-server-off`
  answers it. (A backup made after the decision, while its conflicts were still open, doesn't do that: the row says that the
  state was taken in, so a newer one is a new finding.)

## Part 2: clear vaults (for review)

**Noticing it.** A clear vault's bucket has an index (`.vaulthalla/index-v1.json`) that this server rewrites after each
pass that changed something, and the database keeps its ETag and checksum. If the bucket's index has another checksum
than the recorded one, and it isn't one that this server was about to write (the checksum is noted before each PUT, as
for roots, so a crash between the PUT and its record explains itself), the bucket is ahead. Today the server silently
takes over that index and plans from it, which is how it comes to delete files it has never heard of.

This also covers files that were overwritten, which holding back deletions alone would not.

**The pause** is part 1's: the same table, gate, health finding, command and rule about a bucket that keeps changing.

**Two ways on**, because in a clear vault both make sense:

| | `--take-newer` (recommended) | `--keep-restored` |
| --- | --- | --- |
| new in the bucket | comes in | the vault's own rule: `mirror` + `keep_local` deletes it |
| changed in the bucket only | comes in | the vault's own rule: `keep_local` overwrites it |
| changed on both sides | an open conflict, whatever the policy | the vault's own rule |
| deleted from the bucket | goes to the trash here | uploaded again |
| changed here only | uploaded | uploaded |

The comparison needs what the bucket held at the time of the backup: that is the restored `remote_object_index`, so it is
kept until the decision and not replaced by the bucket's newer index. `--take-newer` is one round with its own plan;
after it the vault's settings apply again. `--keep-restored` shows how many objects it would delete and overwrite before
it asks, and says that only provider versioning could bring them back.

**A layout migrated after the backup.** A backup from before `vh vault migrate-layout` meets a bucket with
`.vaulthalla/root`, which a clear vault has no use for. That vault stays paused, and neither way on is offered: the way back
is `vh vault recover` from the bucket.

**What it costs.** A restored server with clear vaults waits for a person, where 1.43.0 went on (and lost files). It can
also ask once without need: when a release before this one crashed between writing the index and recording it, and the
server was upgraded before its next pass.

**What it can't notice:** a bucket whose index was deleted, and changes made by other tools since the last index. Both
are as today.

**Until it is built**, `docs/vaults/backup-and-recovery.md` describes how to restore without that loss.

## Rejected

- **Adopting the bucket's root automatically when it descends from the recorded one.** A copy of the database passes that
  test too, so two servers would take turns publishing.
- **Giving the restored server a new node id.** Links, paired devices and recovery envelopes name it, and the bucket would
  still have to be taken in first.
- **Pausing deletions only** (a clear vault). It keeps new files and still overwrites changed ones.
