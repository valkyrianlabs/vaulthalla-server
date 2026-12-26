---
title: Opaque Copies
navTitle: Opaque Copies
description: Keep an encrypted copy of a vault on a linked server that holds no usable keys, what that server can and cannot see, and how to set one up, watch it, recover from it and end it.
order: 285
status: published
tags:
  - mirroring
  - linked-servers
  - encryption
  - recovery
---

# Opaque Copies

An **opaque copy** keeps one of your vaults on a [linked server](/mirroring/linking-servers) as ciphertext only. The
server that owns the keys publishes the vault's encrypted files and its encrypted manifest to the server that holds
the copy, at once and again after every change. The server that holds the copy can store it, report on it, dump it and
remove it. It can't open it: it holds no usable keys, and it can't read file names, folders or content.

Link the two servers first. Both must run a release that has opaque copies.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Opaque Copy Or Mirror

Both keep a vault on a second server. They differ in what that server may do with it.

::docs-table[Opaque copy or mirror]{kind="generic"}
| | [Mirror](/mirroring/mirroring-a-vault) | Opaque copy |
| --- | --- | --- |
| The vault's keys | Sent to the other server, wrapped to its key | Never sent; only the vault's recovery envelopes, which the other server can't open |
| People on the other server | Can open and change the files, within the vault role you give that server | Can't open anything |
| If the server that owns the keys is gone | The mirror can take over or detach and carry on | You rebuild the vault from the copy with your recovery kit |
| What it follows | Every change, and deletions | The vault's current files, after every change |
| Version and snapshot history | Optional versions on the mirror | Not part of a copy |

Choose an opaque copy when the second server is somewhere you want to keep your data but not trust with it: a
friend's server, a machine at another site, a host run by someone else. Choose a mirror when people on the second
server should work in the vault, or when it should be able to take over by itself.

An opaque copy is not a backup of what someone deletes: a deleted file leaves the copy at the next publish, once no
manifest generation the copy keeps still names it. Keep your [backups](/vaults/backup-and-recovery).

## What The Server That Holds The Copy Can And Cannot See

It holds what an encrypted bucket holds, plus what it needs to keep the copy in order.

::docs-table[What the server that holds the copy can see]{kind="generic"}
| It can see | How exactly |
| --- | --- |
| That the vault exists, and its display name | The vault's name as it was when offered, shown in its read-outs. |
| The vault's total size and object counts | How many encrypted objects it holds: one per file that isn't empty, plus the manifest's segments and the keys' envelopes. |
| Each object's size | So, roughly, each file's size: there is no padding. |
| When a file changes, and how often | An unchanged file keeps its object from one generation to the next, and each file keeps one identifier inside its encrypted object across versions, so it can tell that a file changed. Not how. |
| Key version numbers | Each encrypted object's header names the vault key version it was sealed with, so it can tell when the keys were rotated. |
| When changes happen | When each new manifest generation and its objects arrive. |
| The server that owns the keys | That server's node id and the fingerprint of its key. |

It also holds the vault's **recovery envelopes**: the vault's keys wrapped to your recovery recipients, exactly as an
encrypted bucket holds them. They are useless without your recovery kit.

And it holds a **claim verifier**: a hash of a claim token that only a holder of the vault's current key can work out.
It opens nothing. It lets that server check, once the copy's link has ended, that someone asking for the copy holds the
vault's key, without learning anything about the key (see [Claim an orphaned copy over the link](#claim-an-orphaned-copy-over-the-link)).
With it come **claim envelopes**: that claim token wrapped to each of your recovery recipients, so that your recovery kit
alone can make the claim. Only a recipient's kit opens one, and what it holds is the token, never a key. They are the
one thing that server hands out before a claim is proven, and only to a server allowed to see the orphan.

It holds **no usable keys**, and it can't read file or folder names, paths or file contents. The manifest that lists
them is encrypted under the vault's keys. No user names, and nothing about who uses the vault, cross the link.

It is not protected against: the server that holds the copy deleting it, refusing to serve it or serving an older
state (the server that owns the keys detects that; see [If The Copy Is Replaced Or Rolled Back](#if-the-copy-is-replaced-or-rolled-back)),
and traffic analysis of the link. The server that owns the keys still holds every key while it runs, as for any vault
([Who Can Read What](/vaults/encryption#who-can-read-what)).

## Set One Up

:::steps

### Offer the vault, on the server that owns the keys

```bash
vh vault list                                          # the vault's number
vh mirror opaque offer <vault> --to <server>           # [--retention <count>]
```

In the web console: **System › Linked servers › Mirrored vaults › Offer an opaque copy**. The dialog lists your vaults
and the linked servers, says why a server can't be offered one now (its link is down, it runs a version without opaque
copies, or it holds the vault already) and states what the other server will hold before you confirm. The console asks
you to confirm it's you, since the vault's ciphertext leaves this server.

### Accept it, on the server that will hold the copy

```bash
vh mirror opaque pending
vh mirror opaque accept <link>                         # or: vh mirror opaque decline <link>
```

In the web console, the offer waits under **Opaque copies offered to this server** with **Accept** and **Decline**.
Nothing accepts an offer on its own. Accepting creates an empty opaque vault on this server; the server that owns the
keys publishes to it within seconds.

:::

An offer nobody answers expires after 7 days. Until it is accepted, the server that owns the keys can cancel it
(`vh mirror opaque cancel <link>`, or **Cancel offer** in the console).

`<server>` is a linked server's number from `vh peer list`, its name or its node id; `<link>` is the offer's number as
`vh mirror opaque list` shows it, or its uid.

### Who May

::docs-table[Who may do what with opaque copies]{kind="generic"}
| Action | Who |
| --- | --- |
| Offer a vault, cancel an offer, end a copy | The vault's owner, a super admin, or an admin role with **Offer vaults as opaque copies** (`admin.mirror.offer_opaque`) that may also edit the vault and assign its vault roles to that server. In the web console, the Mirrored vaults page is for super admins. Once the vault is deleted, super admins. |
| Accept or decline an offer, remove a copy held here | Super admins of the server that holds the copy |
| List the copies held here and dump one (`vh vault opaque list`, `dump`), an orphan included | Super admins of the server that holds the copy, or an admin role there with **Dump opaque vaults** (`admin.mirror.dump_opaque`); from `vh` on that server only, never over a link |
| Recover a vault from a copy over the link | Super admins of the server that owns the keys |
| Claim a kept copy in place (`--from-held`) | Super admins of the server that holds the copy, with the vault's recovery kit |
| Set how long copies are kept once their link ends (`vh mirror opaque retain`, `retain-default`) | Super admins, each server for its own part: the server that owns the keys sets what it asks, the server that holds a copy sets what it does |
| See the orphaned copies a linked server holds, claim one over the link (`--from-orphan`) | Super admins of a linked server that the server holding the copies lets share vaults with it (`vh mirror accept-all <server> on`, set there), with the vault's recovery kit or a key export of the vault |
| Recover a vault from a dump | Whoever may create a vault for its owner on the server doing the recovery, the same rule as [recovering a vault from its bucket](/vaults/secrets-and-key-export#restore-a-vault-from-its-bucket) |
| Any of the above from an AI agent, a scoped device, or a device connected through the relay | Nobody |

A paired Vaulthalla Desktop (a full-access device connected directly) can offer a vault, end a copy with its removal
and remove a copy held here without a console approval: its own connection confirms it, the permissions above still
decide, and each use is recorded in the audit trail.

### Retention

The copy keeps a number of **manifest generations**: the newest and the ones before it, each a complete description of
the vault at one moment. `--retention` sets the number for this copy, 1 to 1000. Without it, the server that owns the
keys asks for its `vaults.opaque.retained_generations` (default 5). The server that holds the copy keeps the smaller of
that number and its own `vaults.opaque.max_retained_generations` (default 5). See
[Configuration](/reference/configuration).

Older generations let you restore the vault as it was a few changes ago. They are not version history: once a file's
content is in no kept generation, the copy no longer holds it.

## Watch It

On the server that owns the keys:

```bash
vh mirror opaque info <vault>
vh mirror opaque sync <link>       # publish now, or retry a copy that failed
```

The web console shows each copy under **Opaque copies** on the Mirrored vaults page, with **Sync now** and **End copy**.
Publishing has one of five states:

::docs-table[Opaque copy publish states]{kind="generic"}
| State | Console | What it means | What to do |
| --- | --- | --- | --- |
| never published | Never published | Accepted, nothing sent yet (or there is nothing to publish). | Nothing: it starts by itself. |
| `publishing` | Publishing | Objects and a generation are being sent. | Wait. |
| `current` | Up to date | The copy holds the vault's newest generation. | Nothing. |
| `behind` | Behind | The last publish stopped for a reason that passes: the link is down, the server did not answer, the copy is being dumped there, or a file changed while it was sent. It is tried again on its own; the next attempt and the last error are shown. | Usually nothing. **Sync now** skips the wait. |
| `failed` | Publishing failed | Something needs a person: the copy is gone there, the link was revoked, the vault has content an opaque copy can't hold, or the copy rolled back or diverged. It is not retried on its own. | Fix the cause, then **Sync now**. For a copy that rolled back or diverged, see [below](#if-the-copy-is-replaced-or-rolled-back). |

Two [health findings](/admin/health) report copies that need you: `system.storage.opaque_copy_behind` (an error as soon
as a copy has failed, a warning when one has not been up to date for more than a day) and
`system.storage.opaque_copy_removed` (the server that held a copy removed it). `vh health list` shows them.

On the server that holds the copy, `vh vault opaque list` and `vh vault opaque info <vault>` show its read-outs: display
name, storage used, object count, the key owner and the last generation received, and for a closed copy its discard
date or that it is held.

## Recover From A Copy

Recovery rebuilds the vault as a local vault on the server you run it on, from the copy and your
[recovery kit](/vaults/secrets-and-key-export#recovery-recipients) (or a key export). It runs from `vh`; the web console
can't run it. Try it first with `--dry-run`: it reads and checks the chosen generation's manifest and reports the file
count, whether the copy holds everything the generation names, and how fresh it is, and writes nothing.

### Over the link

While this server is still the copy's key owner, and the link is up:

```bash
vh mirror opaque info <vault>                            # the copy's link number
vh vault recover --from-copy <link> --kit <kit> --dry-run
vh vault recover --from-copy <link> --kit <kit> [--generation <n>] [--into <name>]
```

On the same server that published the copy, the keys can't be proven by that server's own attestation, so the restore
is a salvage, as for a bucket: add `--salvage` and confirm the vault's name (`--confirm-name <name>` without a terminal).
Over the link, a copy that serves an older generation than the one this server recorded there, or another chain, is
refused.

### From a dump, after total loss

When the server that owned the keys is gone, ask the operator of the server that holds the copy for a dump of it, and
carry the file to your new server:

```bash
vh vault opaque list                                     # on the server that holds the copy
vh vault opaque dump <vault> ./vault.tar
```

```bash
vh vault recover --from-dump ./vault.tar --kit <kit> --dry-run    # on your new server
vh vault recover --from-dump ./vault.tar --kit <kit> [--generation <n>] [--into <name>]
```

A dump works for a copy whose link has ended too. Nothing records what the copy held last, so the report says its
freshness is **unverified**: a copy that serves an older generation it still keeps can't be told from its newest one.

### Claim a kept copy on the server that holds it

When a copy's link has ended and the copy was kept, a super admin of the server that holds it can turn it into a
working vault there, without a dump, by bringing the vault's recovery kit:

```bash
vh vault opaque list                                              # on the server that holds the copy
vh vault recover --from-held <vault> --kit <kit> --dry-run
vh vault recover --from-held <vault> --kit <kit> [--generation <n>] [--into <name>]
```

This makes that server a holder of the vault's keys: you gave them to it with the claim. Only a copy whose link has
ended can be claimed; one still in use by its owner is refused, and so is a claim while a dump of the copy is running.
The copy is replaced by the vault only once the vault is complete: a claim that fails or is interrupted leaves the kept
copy as it was. As with a dump, the report says the copy's freshness is **unverified**, and a claim that the kit can't
fully prove asks for `--salvage`, as any recovery does.

### Claim an orphaned copy over the link

A copy whose link has ended (its owner ended it with **Keep it there, closed**, or the two servers were unlinked) is an
**orphan**: the server that holds it keeps it, closed, and none of its ciphertext leaves that server to anyone who has
not proven the vault's key. Another linked server can restore the vault from an orphan without a dump being carried by
hand, when two things are true:

- the server that holds the copy lets your server share vaults with it: its super admin turned on
  `vh mirror accept-all <your server> on` there (the setting that accepts every vault your server offers it, off by
  default). That is what lets your server see its orphans; nothing new is granted;
- you have the vault's **recovery kit** (one of its recovery recipients when the copy was last published), or a **key
  export** of the vault (`vh vault keys export`, or your Vaulthalla Desktop backup) that includes the vault's key as it
  was when the copy's link ended.

On your server:

```bash
vh mirror opaque orphans <server>                                     # what that server shows you
vh vault recover --from-orphan <server>:<copy> --kit <kit> --dry-run
vh vault recover --from-orphan <server>:<copy> --kit <kit> [--export <export>] [--generation <n>] [--into <name>]
```

`orphans` lists, for each orphan, its number there, display name, size, object and manifest generation counts, the node
id of the server that owned its keys, whether it can be claimed over the link, and whether your kit alone can claim it
(it holds claim envelopes). Nothing else of a copy is shown.

With a key export, the recovery works out claim tokens from the export's keys. With the kit alone, it first asks the
other server for the copy's claim envelopes (the only thing that server hands out before a claim is proven; it records
that it did, with numbers only), opens the one addressed to your kit, and presents the token inside. A kit none of
the envelopes is addressed to is refused (`opaque_claim_kit_mismatch`) before anything is presented, and a copy that
holds no envelope (published by a release without them, or while the vault had no recovery recipient) is refused for a
kit alone (`opaque_claim_key_missing`): a key export still works. The server that holds the copy compares
their hash with the copy's claim verifier and learns only whether they match. Only then does it serve the copy's
generations and objects to your server, read-only and for this claim only; your server downloads and checks every file
exactly as for `--from-copy`, writes nothing until all of it is checked, and restores the vault as a local vault you
own. The copy stays on the other server as it was, an orphan for its operator to keep or remove.

- **Wrong attempts are limited.** A claim that proves nothing is refused (`opaque_claim_refused`) and nothing is
  released. After 5 wrong attempts at one copy, or 10 by one server, within an hour, that server refuses claims for 15
  minutes (`opaque_claim_cooling_down`). Each refusal is recorded in its audit trail with numbers only.
- **One claim at a time per copy.** While one runs, the copy is not listed, another server's claim is refused
  (`opaque_copy_being_claimed`) and so is a claim in place there. A claim ends with the recovery, or after 10 minutes
  unused.
- **Copies from before claim verifiers** (published by a release without them, or to a server running one) show as not
  claimable and are refused (`opaque_claim_unverifiable`): a super admin of the server that holds the copy can claim it
  in place or dump it for you.
- **Tied to the server that holds the copy.** The claim token, and the claim envelopes, work only at the server the
  copy is on: they are bound to that server's identity key as the two servers pinned it when they linked, so a server
  you present them to can't use them at another server holding a copy of the same vault, and envelopes copied from
  another server don't open (`opaque_claim_kit_mismatch`). Your server uses only a key it pinned for that server;
  otherwise it refuses before presenting anything (`opaque_claim_key_unpinned`), and the claim in place on that server
  still works.
- **When the holding server's identity key changes.** A copy stays claimable over the link by a server that pinned
  the key the copy's proof was bound to; another server is refused as above. Until the key owner pins that server's
  new key, the copies it publishes there can't be claimed over the link.
- As with a dump, the report says the copy's freshness is **unverified**.

### Keep the copy

Add `--keep-copy` to keep the server that held the orphan as your restored vault's opaque copy, without uploading the
vault again:

```bash
vh vault recover --from-orphan <server>:<copy> --kit <kit> --keep-copy
```

Once your vault is restored, your server presents the claim token a second time in the same claim and asks the other
server to re-bind the copy to it. That server checks the token again, records your server as the copy's key owner, and
opens and links the copy, all in one step; your server then links it too, starting from the generation it just
restored and checked. From then on it is an ordinary opaque copy of your vault: changes reach it on their own, and the
first one sends only what changed. The kept copy's history starts from the generation that was restored: older
generations the other server still kept are dropped at the first delivery (the content only they name is deleted
there), so they can't be restored any more. `vh mirror opaque list` shows it on both
servers; the other server's old row for the copy reads as re-bound.

A failure at any point leaves either the orphan as it was or a copy linked on both servers, never a copy that belongs to
no one or to two servers. If your server loses the other server's answer, the report says the copy is **pending** and
your server asks that server what became of it as soon as their link is up: either it is linked, or that server never
takes it from then on and the copy stays an orphan there. Your restored vault is complete in every case.

`--keep-copy` is refused before anything is written when the restore needs `--salvage` (a salvage re-encrypts the vault
under a new key, which the copy is not under: `opaque_keep_copy_salvage`), with `--generation` other than the copy's
newest (`opaque_keep_copy_not_head`), when your server already has an opaque copy of the vault with that server
(`opaque_already_held`), and when that server's release can't do it (`opaque_not_supported`).

### Which generation

`--generation` picks one of the generations the copy keeps; without it, the newest, which is always sent whole. Every
file of the chosen generation is downloaded and checked before anything is written. A generation is **incomplete**
when the copy lacks content it names: an older generation sent while the copy was catching up, whose files had been
overwritten here since. An incomplete generation is refused with the number of files it lacks and the first of their
names, never restored with empty files. `vh mirror opaque info` and the console say from which generation on the copy
is restorable in full.

Version and snapshot history are not part of a copy: the restored vault has the files of that generation, nothing
older. Users, shares, roles and other settings are not in the copy: they come from your database backup.

## End Or Remove A Copy

### End it, on the server that owns the keys

```bash
vh mirror opaque end <link> --remove-copy    # the server that holds it deletes it
vh mirror opaque end <link> --keep-copy      # it keeps it, closed
```

In the web console, **End copy** asks the same question, with no answer chosen for you. You must pick one:

- **Remove it there:** the server that holds the copy deletes it once it is told. This can't be undone, and the vault can
  no longer be recovered from that copy. The console asks you to confirm it's you. If that server keeps the copies your
  server asks it to remove (its choice: see [How Long A Copy Is Kept](#how-long-a-copy-is-kept)), it keeps it, closed,
  instead, and your server shows that it did and until when.
- **Keep it there, closed:** that server keeps the ciphertext, closed, until its operator removes it. Nothing reads or
  writes a closed copy, not even the server that owns the keys; its operator can still dump it, and the vault can be
  recovered from that dump.

Publishing stops at once. The copy shows **Ending** (`ending`) until the other server has been told, which is retried
while it is unreachable, then it ends with what became of the copy. While it is ending, the vault can't be offered to
that server again. A server that stays unreachable for good is resolved by unlinking the two servers.

### What the operator of the server that holds the copy can do

Without asking anyone: decline an offer, look at the copy's read-outs, dump it, and remove it at any time:

```bash
vh mirror opaque remove <link>
```

In the web console, **Remove copy** on the copy's row. The server that owns the keys is told, the copy ends there as
removed by the other server (`host_removed`), and its health check reports it until the vault is offered to that server again. `vh vault delete` refuses an
opaque copy and names this command.

### Unlinking

[Unlinking](/mirroring/linking-servers) the two servers ends every copy between them: offers are cancelled, the server
that owns the keys stops publishing, and the server that holds a copy keeps it, closed, until its operator removes it
or, if it set copies of that server to be discarded, until its retention ends (see
[How Long A Copy Is Kept](#how-long-a-copy-is-kept)). Nothing is deleted otherwise.

### Deleting a vault that has copies

Deleting the vault asks what happens to its copies when it is purged: `vh vault delete <vault> --remove-copies` or
`--keep-copies`, and the same choice in the console's delete dialog. Nothing happens to the copies until the purge, and
restoring the vault leaves them as they were. With `--keep-copies`, nothing is published to them any more, the vault can
still be recovered from one with `vh vault recover --from-copy`, and a super admin can end one later. See
[Deleting And Restoring Vaults](/vaults/deleting-vaults).

## How Long A Copy Is Kept

Once a copy's link has ended and the server that holds it kept it, the copy stays there until someone removes it. Each
server can say more than that, for its own part, per linked server and per copy:

::docs-table[Who sets what about a copy whose link has ended]{kind="generic"}
| Setting | Set on | Default | What it does |
| --- | --- | --- | --- |
| Ask (`--ask <days>`) | The server that owns the keys | Off | Asks the server that holds the copy to keep it that many days after its link ends. It goes with the offer, and again whenever it changes or the copy is ended. |
| Keep removed copies (`--keep-removed on`) | The server that holds the copy | Off | Keeps a copy its owner asks to remove (`--remove-copy`), closed, instead of deleting it. |
| Own retention (`--days <days>`) | The server that holds the copy | None | Its own number of days. It can only lengthen what is asked: the longer of the two applies. |
| At the end (`--at-end discard` or `hold`) | The server that holds the copy | Hold | When the days run out, discard the copy, or hold it with no deadline, an orphan waiting for a claim. |

The days count from when the copy closes, when its link ended. A copy gets a discard date only when a number of days
applies and the server that holds it says discard; otherwise it is held. With every setting at its default nothing
changes from before: a removal removes, and a kept copy stays until its operator removes it or someone claims it.

Per linked server, on either server (each sees only its own part):

```bash
vh mirror opaque retain-default <server>                          # show
vh mirror opaque retain-default <server> --ask 30                 # on the server that owns the keys
vh mirror opaque retain-default <server> --keep-removed on --days 60 --at-end discard   # on the server that holds them
```

Per copy, which overrides the linked server's setting (`default` goes back to it):

```bash
vh mirror opaque retain <link>                                    # show
vh mirror opaque retain <link> --ask 90                           # on the server that owns the keys
vh mirror opaque retain <link> --at-end hold                      # on the server that holds it
```

The server that owns the keys sets only its ask, and the server that holds the copy sets only what it does: each
refuses the other's options. Turning a copy (or a linked server's copies) to discard is a decision to delete it later:
in the web console it asks you to confirm it's you. Changes are recorded in the audit trail.

### What each server sees

- **The server that owns the keys** shows its ask for each copy, whether the other server has been told it yet, and
  what that server reports it will do: whether it keeps copies it is asked to remove, how many days it will keep a
  closed copy, and whether it then discards or holds it. The report comes with every publish and every change of the
  ask. When a copy ends and is kept, it shows the date the other server will discard it, or that it holds it.
- **The server that holds the copy** shows the owner's ask, its own policy for the copy and where each part comes from
  (the copy's own setting, the linked server's, or the default), and for a closed copy its discard date or that it is
  held: in `vh mirror opaque list` and `retain`, and in `vh vault opaque info`.
- **A server allowed to see the orphans** (`vh mirror opaque orphans`) sees each orphan's discard date, or that it is held.

Both servers must run a release that has this; with an older one on the other end, nothing is asked and nothing is
reported.

### Discarding

The server that holds the copies checks every minute, and at start-up, for closed copies past their date. It discards
one only while it is an orphan: never a linked copy, a copy being claimed over the link or in place, or one being dumped
(it is tried again later). Each discard is recorded in the audit trail (`opaque.copy.discard`) with the copy's number,
the days and the date, and the copy's row reads removed, `retention_expired`. A claim of a copy with a date works as
any claim until then; a copy re-bound to the server that claimed it (`--keep-copy`) is linked again and has no date.

## If The Copy Is Replaced Or Rolled Back

Every publish, and every time the link comes back up, the server that owns the keys checks the copy's generations
against what it recorded there. The server that holds the copy can't forge a generation: each is sealed under the
vault's keys with its number inside. If the copy serves an older generation than the one recorded, or a different
chain, the copy's publishing **fails** with "the server serves an older state than it was sent" (`host_chain_rolled_back`)
or "the server holds another chain" (`host_chain_diverged`). Nothing is sent or deleted on either side, and the health
finding is raised at once. **Sync now** checks again and stays failed while the copy is wrong.

To resolve it, end the copy with **Remove it there** (`--remove-copy`), then offer the vault again: the new copy starts
afresh. The same applies when the server that holds the copy no longer has it (`host_copy_missing`).

## Limits

- **A vault that keeps files only in its bucket is refused.** A copy is published from the files this server holds. A vault
  with the `cache` sync strategy keeps them in its bucket and only caches them here: switch it to `sync` or `mirror` first
  (`vh vault update <vault> --sync-strategy sync`). In a hybrid vault, store everything on disk first (`vh fs store`). A vault that still holds files in a legacy format
  is refused until its format conversion finishes.
- **A key rotation re-uploads every object.** Rotating the vault's key re-seals every file, so each becomes a new object
  and the copy receives the whole vault again.
- **A kept copy can't be attached again by an offer.** After **Keep it there, closed**, a new offer of the vault to that
  server is refused until its operator removes the kept copy: remove it, then offer the vault again. A server that
  restores the vault from that copy over the link can instead keep it as its own copy with `--keep-copy` (see
  [Keep the copy](#keep-the-copy)).
- **From a dump or an orphan, freshness can't be verified.** Over the link, a copy that rolled back is caught while the
  server that owns the keys still has its records; after total loss it can't be.
- **A kit alone claims only a copy with claim envelopes.** A copy published by a release without them, or while the
  vault had no recovery recipient, needs a key export; a recipient enrolled after the copy's link ended is not covered.
  Without either, ask the operator of the server that holds the copy for a claim in place or a dump.
- **A claimed orphan stays where it is, unless you keep it.** Without `--keep-copy`, restoring an orphan over the link
  doesn't attach it to your server as its opaque copy; with it, the copy becomes yours. A restore that needs
  `--salvage`, or one of an older generation, can't keep it: restore it without, then offer the vault to that server
  afresh once its operator has removed the orphan. The generations the copy kept before yours are recorded as not
  restorable in full (only the one you restored and later ones are), and their content that your vault no longer names
  is deleted there at the first delivery.
- **No version history.** A copy holds the vault's current files and the few generations it keeps.
- While a vault has an open opaque copy offer or link, switching its core role with a mirror, or a take over, is
  refused, and a server that holds an opaque copy of a vault is not offered a mirror of it too.

Command reference: [vh mirror opaque](/cli/mirror#vh-mirror-opaque), [vh vault recover](/cli/vault#vh-vault-recover) and
[vh vault opaque](/cli/vault#vh-vault-opaque).
