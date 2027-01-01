# Live sync progress and copies

What a person can see of a cloud vault's sync while it runs, and how complete each bucket's copy is. Built 2026-12-25 for
1.44.0 (capability `sync.progress`). Its Desktop half is the Sync page of a server in vaulthalla/desktop; the
console shows the same over all vaults on its **Sync** page, and of one vault on that vault's **Sync & cost** tab.

Why: a first upload of several hundred gigabytes runs for most of a day. Before this there was one status per round
(`running`, then `success` or `error`), a file counted only when all of it was up, a file that failed early was reported
when the round ended hours later, and an average speed gave a time left that was wrong by hours, because the last file of
a round goes alone.

## Two questions, two answers

| Question | Commands | From |
| --- | --- | --- |
| What is the sync doing? | `sync.progress.get`, `sync.progress.subscribe`, the event `sync.progress.changed` | the memory of the process (`sync/Progress.hpp`) |
| How complete is each copy? | `sync.parity.get`, `sync.parity.missing` | the database and the disk (`sync/Parity.hpp`) |

Neither sends a request to a provider, and neither writes to the database while files move. Models:
`core/usage/src/contract/models/sync.cpp`. Views and access: `ops/SyncStatus.hpp`. Push: `protocols/ws/SyncNotifier.hpp`.

## Progress

**The registry.** A pass (`sync::Cloud`) begins an entry for its remote, reports its phase (preparing, comparing,
transferring, finishing), hands over its plan and ends with the status its event gets. Each upload or download task holds a
`Pass::Transfer` for its place in the plan. Readers take a snapshot. A restart empties the registry. Every
vault's newest run that a stop or a crash cut short is then put back as its last round, from its `sync_event`
(`ops::sync_status::restoreCutShort`: what it planned and what its last heartbeat stored), so whoever watched it is told how
far it came. The next pass takes its place.

**Inside a file.** `storage::s3::TransferObserver` is installed on the transferring thread. The bytes come from what
libcurl counts anyway (its progress callback, throttled to one report every 250 ms), for single PUTs, streamed uploads,
downloads and the parts of a multipart upload. A part counts for good once the provider confirmed it; when it has to be
sent again, the file's figure falls back to the confirmed parts. `Controller::uploadMultipart` also reports a retry as it
happens: which part, which try of how many, why (the connection, or the provider is busy) and when the next one is due.

**Failures** appear when they happen. A file that failed stays listed for the rest of the round and until a later round
moved it, or a full round found that nothing has to be done about it. A round that never got to it (a scoped one, one that
ran out of requests) keeps it. The first 200 failures of a round keep what went wrong, as UTF-8 and cut at 600 bytes;
the others are only known to have failed, because every reader copies them.

**The next round.** `sync::Controller::nextPass`: scheduled (with the time), starting, or after the running one (with the
interval, or the backoff after failures).

**Time left** (`progress::estimate`). An average is wrong at the end of a big transfer: eight files at once may reach
60 MB/s together where one alone reaches 9. So `Rates` learns the speed of one file by how many went at once, waits between
the tries of a part included, and the estimate plays the rest of the queue through:

- files are taken in the plan's order, as many at once as the sync has workers, each at the speed one file has at that
  number of files at once;
- where a number was never measured, the cautious side takes the nearest measured one and the hopeful side lets every file
  keep its speed, or gain by half for every halving; the answer is that range, never one number;
- small files take requests and disk rather than bandwidth, and count by their measured time;
- there is no answer before about twenty seconds of measurements, and none when nothing moves.

`alone` names the stretch in which only the last large files are still moving, because "why is it so slow now" is the
question that comes up there.

## Copies

For every live file of the vault and each remote, `parity::survey` asks the planner's own question: is there anything to
send or fetch? What the planner would leave alone is held. The rest is missing, with a reason: it goes next, both sides
changed, newer content comes from the bucket, the settings never send it, it is being written, only an archived copy
exists, the bucket that has it can't be read, or no copy exists. While a pass runs, `sending` and `failed` come from the
registry.

**What says that a copy is there** is shown with it, the strongest first, and never merged into one number:

| Label | Means |
| --- | --- |
| `listed` | The provider's own list named the object, and nothing was sent to that key since. `listed_at` says when. |
| `checksum` | The provider answered the upload with a checksum of what it stored, and it matched what was sent. |
| `records` | Only this server's records of a finished upload. |

`listed` comes from a complete listing the server made for its own reasons (a reconcile, a bucket filled by a second
remote). Asking for the copies never starts one, since listing a big bucket costs requests. `last_success_at`
is the last pass that ended well over the whole vault.

A survey is shared by everyone who asks within a few seconds, for longer when the vault is large enough that surveying it
takes long.

## Who sees what

- Whoever may view a vault's stats sees totals over the whole vault (`whole_vault`). Whoever may only browse it gets
  totals over the files their role lets them look up, and nothing that tells how many others there are, apart from
  `active_hidden`: the number of files moving that they can't see, without names or sizes. So a round that failed only at
  files they can't see reads as a good one, a failure of theirs comes without its time (kept only for the first 200 of all),
  and `alone` is left out. Three figures stay true for the bucket as a whole, because anything else would be wrong: the time
  left counts in that others take turns with their files, the next round comes when it comes (later after failures), and the
  last full sync is the bucket's.
- They read a plain sentence in place of a provider's error, which can name the bucket and the account behind it.
- File names always pass the caller's Lookup on the file and on every folder above it, for administrators too.
- A vault behind an identity check that the session hasn't passed shows its totals, no names (`names_hidden`) and no reason
  for how the last round ended, since an error can name a file. The check is asked of the vault's current settings for every
  answer.
- Relayed (Vaulthalla Cloud) sessions don't get these commands; scoped devices do, as reads.

## Push

`sync.progress.subscribe` follows one vault or all the account may follow, later ones included. An event holds everything
there is to say about its vault, so a skipped or lost one costs nothing: at most one a second for each vault, one every five
seconds while a pass runs without news (a transfer that hangs is seen to hang), and none for a session with 64 frames
waiting. Access is looked at again every 30 seconds, and with the next look when the change journal numbered a change of
somebody's (`ChangeLog::accessEpoch`), twice, since the journal is ahead of what the daemon keeps in memory; a vault that may no longer be followed ends with `{"vault_id": N, "subscribed": false}`. A sign-in that ended
(sign-out, revocation, idle) gets nothing more, though its socket is still open. One session's error is logged and costs the
others nothing. An answer that takes long to make, for a round over very many files, comes less often, but every ten
seconds at least. Nobody subscribed
means nothing computed.

## The sign

Both clients carry a small sign on their Sync entry (Desktop also on its menu bar icon) while there is something to know:

- **moving**: a round has files or deletions on their way;
- **trouble**: a file failed, in the running round or in the last one while no later round took it up, or a running round is
  stuck: every file in flight began more than a minute ago and nothing arrived for half a minute.

A round that only compares has none, since one comes every few minutes. The two differ in shape and in words, not only in
colour. The clients work it out from the same answer (`syncSign` in the console's `progress/model.ts`, `SyncSign` in
Desktop's `SyncWords.swift`), so the server sends nothing for it. An open console therefore holds one subscription over all
vaults, shared by the sidebar, the Sync page and the vaults' tabs.

## Compatibility

Additive: five commands, one event and the capability `sync.progress`. A client asks `meta.hello` for the capability and
shows nothing without it. An older client never subscribes, so it is never sent the event.

## Not built

- "Compare with the provider now" from a screen. `vh vault sync reconcile` lists the bucket today; a button needs a cost
  preview and an approval first.
- Bytes for deletions, and progress of local vaults (their passes move nothing over a network).
- History. The events of past passes are in `sync_event` as before.
