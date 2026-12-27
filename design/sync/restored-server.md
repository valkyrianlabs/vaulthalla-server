# A server restored from an older backup, and its buckets

Status: built for encrypted vaults (`opaque_v1`). Vaults with readable names (`path_v0`) follow the general sync rule
(decided by the maintainer on 2026-12-26: what is in the bucket counts, nothing pauses); this document only says how they
recognise what the server published itself.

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

**A server writes to an encrypted vault's bucket only while it knows what the bucket holds.** When the bucket's newest root
is newer than the one this server remembers, nothing is written there first. Then:

- **It can prove that it published that root itself:** the next pass takes the bucket's state in, without a question, whatever
  the vault's conflict setting is.
- **It can't:** a second installation can't be ruled out. The server asks, once for all its vaults, in plain words. Until it
  is answered, reading goes on: files here open, files that are only in the bucket are fetched, and local changes wait.
  Nothing times out into an answer.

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

### The proof

The server keeps a list of the roots it published beside its logs, one small file per vault and bucket
(`published-roots/<vault uid>-<remote id>`, `vault_manifest/PublishedRoots.hpp`): a line before each root is sent, and one
once it is the bucket's. It isn't in the database, and the documented backup doesn't contain the log directory, so a restore
sets back the one and not the other. The bucket's root is proven when it is in the list and no later root of this server is
known to have reached the bucket (`Standing::Newest`). Why that is enough:

- **Another installation with a copy of the database** publishes roots of its own, which are not in this list. If it exists
  and has not published since, nothing is lost by taking in what this server published itself. It then finds a root that names
  it and that isn't in *its* list, and asks.
- **A cloned machine** has a copy of the list up to the moment of the clone. From then on the same holds.
- **The bucket was set back** to an earlier root of this server: a later one is in the list as sent (`Passed`), so it asks.
- **The list is missing or older** (new hardware, the whole machine set back to a snapshot, the logs deleted, a release before
  this one): it asks.
- **The bucket changed while this server watched** (`moved_at`): it asks, whatever the list says.

So the list can only save a question. A root is authenticated with the vault's key before any of this, and whoever can write
to the log directory already runs as the server. A machine id would prove less: a restore on new hardware looks like a copy,
and a cloned disk looks like the original.

A third case can't even be read: **the vault's key was rotated after the backup**, so the newest root is sealed with a
version this server doesn't have. Without more care that reads as "no root", or an older root that a versioned bucket keeps
stands in for it, and the server would publish over the newest one. The key version is in the root's clear header, so a root
of this vault under a newer version than the server's current one is recorded too (`key_version`, no epoch) and holds the
bucket, whoever wrote it. The blocker is `manifest_key_missing`; once the key is imported, the root is opened and judged as
above. The session's repair of a version log never deletes such a root version (`RootKeepingStore`). If somebody put a root
there that no key opens, deleting that object from the bucket ends the wait.

## Encrypted vaults

**Before the first write.** `storage::Remote` compares its recorded root with the bucket's once per start, before a pass
does anything else (`requireKnownState`: trash purge and key rotation included) and before any other write to the bucket
(`requireWrite`). It costs one HEAD per bucket and start; a pass that waits costs one HEAD too. While the bucket is ahead,
the access gate holds the remote read-only (`remote_access::hold`), so the last line in front of every PUT, COPY and DELETE
refuses as well. If the bucket can't be reached, the check is made with the next request that can.

**Going on.** With the proof, the find is recorded as accepted by "this server" (`accepted_by`, and an audit event), and the
same pass goes on. Without it, `vh vault remote catch-up all` (ws `vault.remote.catch_up_all`, and a panel under Health ›
Storage in the console) asks every bucket and says per vault what taking its state in would do here: files that come in,
change, move, and go. `--confirm all` decides for all of them, with a `keys` step-up. A vault that can't start is left out
with its reason; a second server that shows itself on one bucket stops the answer for all. One vault alone:
`vh vault remote catch-up <vault>` (`vault.remote.catch_up`).

The next pass, which starts at once, applies the bucket's root as it applies another server's (`vault_manifest::apply`,
manifest-applier.md): a three-way merge with the root this server remembers as the base. So:

- until nothing is open any more, no pass treats a different object as damage and overwrites it, as it does in a bucket only
  this server writes to (`Planner`, `Cloud::mergingAhead`);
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
have it under the manifest (`ahead`); the operators get one alert for the server, however many vaults wait, and one for each
bucket that moves; the health finding `system.storage.bucket_ahead` lists the vaults that wait. Agents can't decide it: the command isn't in their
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

## Vaults with readable names

There is no pause and no question: one side changed since the last sync, the other follows. After a restore that already
takes in what changed only in the bucket, for every conflict setting. One case needs more: the restored server's **own** newer
content also has to win where `keep_local` would put the restored content back. The bucket's index
(`.vaulthalla/index-v1.json`) says which content that is, because only a Vaulthalla server writes it. For a file unchanged
here since the restored database's last sync:

| The bucket now | The bucket's index | The restored database | Meaning |
| --- | --- | --- | --- |
| ETag B | B | A, or no row | this server's own later upload: taken in, also with `keep_local` |
| ETag C | B, or nothing | anything | somebody else's change: the vault's setting decides |
| no object | not listed | A | this server deleted it later: to the trash here, also with `keep_local` |
| no object | still listed | A | deleted directly in the bucket: the vault's setting decides |

- An upload by somebody else is not in the index, so it is never mistaken for the server's own.
- A repeated or slow sync and a crash while publishing don't look like this: the database is written before the index is sent.
- Index and database rows are kept per bucket, so a second bucket changes nothing.

The comparison needs the restored rows as they were: 1.43.0 replaced the object index with the bucket's before the pass was
planned, which is how it comes to delete files it has never heard of. `Remote::notePublishedSince` compares first, and keeps
what it found in `sync_sent` (migration 211, `.claude/context/bucket-rule.md`). `vhh drill upgrade` proves it on real packages,
stage `restored`, for every type of vault and all four conflict settings. Going back to 1.43.0 itself needs the read-only step in
`docs/vaults/backup-and-recovery.md` (stage `late-restore`).

## Rejected

- **Adopting the bucket's root automatically because it descends from the recorded one.** A copy of the database passes that
  test too, so two servers would take turns publishing. The server's own list of what it sent is what makes the difference.
- **Pausing vaults with readable names until a person decides.** Permissions already say who may write to a bucket, and what is
  in it counts as newer.
- **Giving the restored server a new node id.** Links, paired devices and recovery envelopes name it, and the bucket would
  still have to be taken in first.
- **Holding back deletions only** (readable names). It keeps new files and still overwrites changed ones.
