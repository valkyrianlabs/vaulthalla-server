---
title: Sync
description: Configure and troubleshoot local, S3, and R2 vault sync behavior, remote indexes, dry-runs, inventory imports, event ingestion, and reconcile.
order: 230
status: published
tags:
  - vaults
  - sync
  - s3
  - r2
---

# Sync

Vault sync keeps Vaulthalla's local state, metadata and remote object storage aligned according to the vault type and sync policy. S3/R2 sync adds remote-index management, request budgeting and price-budget checks.

```bash
vh vault sync <vault>              # sync now
vh vault sync info <vault>         # policy and remote-index state
vh vault sync dry-run <vault>      # plan the work first
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Sync Commands

::docs-table[Sync commands]{kind="generic"}
| Task | Command | Notes |
| --- | --- | --- |
| Sync now | `vh vault sync <vault>` | Refused while Scheduled sync is off for the vault. |
| Show policy and remote-index state | `vh vault sync info <vault>` | Source, indexed time, manifest ETag, generated time, object count, fresh or stale. |
| See past runs and their errors | `vh vault sync runs <vault>` | The newest first; `--since 24h`, `--json`. |
| Change the policy | `vh vault sync set <vault> --interval 15m` | Also `--on-sync-conflict`, `--list-every`, `--sync-strategy` and `--max-remote-index-age` for S3/R2 vaults. |
| Plan without syncing | `vh vault sync dry-run <vault>` | [Dry-Run](#dry-run) |
| Index a large existing bucket | `vh vault sync inventory <vault> --file inventory.csv` | [Import S3 Inventory](#import-s3-inventory) |
| Feed saved event notifications | `vh vault sync events <vault> --file s3-events.json` | [Ingest S3 Events](#ingest-s3-events) |
| List the bucket once | `vh vault sync reconcile <vault> --allow-list-scan` | [Reconcile](#reconcile) |
| See what isn't the same in the bucket | `vh vault sync bucket <vault>` | [When The Bucket Changes](#when-the-bucket-changes) |
| Resolve sync conflicts | `vh sync resolve` | [Resolving Conflicts](#resolving-conflicts) |

Change common policy fields:

```bash
vh vault sync set <vault> --interval 15m
vh vault sync set <vault> --on-sync-conflict ask
```

S3/R2 policy updates:

```bash
vh vault sync set archive --sync-strategy cache --on-sync-conflict keep_local
vh vault sync set archive --max-remote-index-age 24h
```

## Watch A Sync

The **Sync** page shows every vault with a bucket that you may see, live: in the sidebar of the web console, and under the server in Vaulthalla Desktop. A vault's own **Sync & cost** tab in the web console shows the same for that vault:

- how much is done, in files and bytes, and the current speed
- each file on its way with its own progress, also inside one large upload
- files that failed, as soon as they fail, and uploads that are repeating a part after a dropped connection
- when the next round is due

The time left is a range. Several files at once are often much faster together than the last large file alone, so the estimate follows what is still in the queue and says when the end will be slower.

While files are on their way, **Sync** in the sidebar carries a dot and says how far along it is. An exclamation mark means that a file could not be sent, or that nothing has arrived for half a minute. The short check every few minutes that finds nothing to send shows neither.

Progress is kept in memory: after a restart it is empty until the next round starts.

### How Complete A Copy Is

Below the running sync, each bucket shows how many of the vault's files it holds in their current version, and what says so:

::docs-table[What says that a copy is there]{kind="terms"}
| Label | Meaning |
| --- | --- |
| In the provider's own list | The provider's own list named the object, at the time shown, and nothing was sent since. |
| Confirmed by the provider's checksum | The provider answered the upload with a checksum, and it matched what was sent. |
| Known only from the server's records | The server recorded a finished upload. The provider hasn't confirmed it separately. |

**Show which** lists the files a bucket lacks, with the reason for each: waiting for the next round, being sent, failed, a conflict to decide, or a copy that exists only in archive storage.

Opening this view sends no request to the provider. To have the provider's own list checked, run a [reconcile](#reconcile).

You see file names only where your vault role lets you look. Without permission to see the vault's statistics, the totals cover only the files you can see.

## Sync Strategies

S3/R2 vaults have one sync strategy. These are the strategies of one vault's sync against its bucket:

::docs-table[S3/R2 sync strategies]{kind="generic"}
| Strategy | Use when | Important behavior |
| --- | --- | --- |
| `hybrid` | You want to choose by folder what is on this server and what is in the cloud only. | Always encrypted. See [Hybrid Vaults](/vaults/s3-r2-vaults#hybrid-vaults). |
| `cache` | You want a local working cache over a bucket. | The bucket has every file, and this server what was used here. A file is fetched when it is opened. |
| `mirror` | Every file should be on this server and in the bucket. | Before 1.44 there was also `sync`, which does the same. The name is still accepted, and such vaults are shown as `mirror`. |

Choose the strategy before connecting Vaulthalla to a bucket with existing data. Use dry-run and request budgets to understand planned work. Local vaults have no strategy; their only sync setting is the conflict policy below.

A vault created without a strategy or conflict policy gets the operator's defaults, `vaults.s3.default_remote_sync_strategy` (`hybrid` unless changed, and `cache` for a vault without upstream encryption) and `vaults.s3.default_remote_conflict_policy` (`auto` unless changed); see [Configuration](/reference/configuration#vault-defaults).

## When The Bucket Changes

A vault and its bucket follow each other. What changed on one side since the last sync, the other side does too. What that means
depends on whether anybody can change the bucket sensibly.

### Buckets With Readable Names

Without [upstream encryption](/vaults/s3-r2-vaults#upstream-encryption) the bucket holds each file under its own name, and you or
another program can work in it directly:

::docs-table[What a vault does]{kind="generic"}
| Since the last sync | The vault |
| --- | --- |
| a file was changed or added here | uploads it |
| a file was deleted here | deletes the object, once the file has left the [trash](/vaults/trash) |
| an object was changed or added in the bucket | takes it over. A cache vault only lists it until somebody opens it |
| an object was deleted in the bucket | moves the file here to the trash |
| a file was changed on both sides | goes by the [conflict setting](#conflict-setting) |

- **Nothing is lost at once.** What a change in the bucket replaces or removes here stays in the vault's trash for at least
  24 hours, whatever the trash's own time is, or until you decide ([smart versioning](#smart-versioning)). That doesn't count towards the trash's size limit. Only a full disk ends it
  sooner, and then health says so.
- **A deletion has to be proven.** The object must be missing from a complete listing or named by a notification, and the
  provider must then confirm that it is gone.
- **An unknown object is never deleted.** When a vault meets a bucket for the first time, what is only here is uploaded and what
  is only there is taken over.
- **Vaulthalla's own uploads aren't changes.** They are recorded before they start, also when the connection drops or the server
  restarts during one.

To notice what somebody changed, the server lists the bucket regularly: every hour up to 100,000 files, every day above that. A
listing costs one request for each 1,000 files and stays within the vault's request budget. Set it with
`vh vault sync set <vault> --list-every 1d`. While [events](/vaults/event-sync) work, no listing is needed.

### Encrypted Buckets

In an encrypted bucket, as every hybrid vault has, nobody can change a file by hand, so this server decides. An object that is
gone or can't be read is damage. The server uploads its own copy again and counts it on the **Sync** page. Without a copy here the
file stays listed, and health reports it as lost. What somebody else puts there is never taken over; see
[Event-Driven Sync](/vaults/event-sync) for `foreign_objects`.

An older vault can have encrypted content under readable names. There a deletion is followed, and content that isn't this vault's
is damage.

### Conflict Setting

For buckets with readable names, under **Further settings** on the vault's **Sync & cost** tab, or with
`vh vault sync set <vault> --on-sync-conflict <setting>`:

::docs-table[S3/R2 conflict settings]{kind="generic"}
| Setting | A file that changed here and in the bucket |
| --- | --- |
| `auto` (default for new vaults) | The newer one wins. Before 1.44 this was called `keep_newest`, which is still accepted. |
| `keep_local` | This server wins. It also puts back what somebody only changes or deletes in the bucket. Choose it when nothing but Vaulthalla should write there. |
| `keep_remote` | The bucket wins. Choose it when another program fills it. |
| `ask` | The file waits for your [decision](#resolving-conflicts). Everything else keeps syncing. |

If a file was changed on one side and deleted on the other, the changed file wins under `auto` and `ask`. Existing vaults keep their setting.

Local vaults use `overwrite`, `keep_both` or `ask` ([Local Vaults](/vaults/local-vaults#sync-behavior)).

### Smart Versioning

Under `auto` a change in the bucket can replace or remove a file that you still need. When a vault on `auto` keeps no
[versions](/vaults/recovery) of its own, the server therefore keeps the version it had whenever something changes in the bucket that
Vaulthalla didn't do. When a file changed on both sides, it keeps the version that didn't win. Nothing is asked, and nothing waits:
the vault follows its bucket at once.

The **Sync** page of the web console and of Vaulthalla Desktop lists these changes as **Changed outside Vaulthalla**. For one file,
some or all you decide:

- **Keep the change**: everything stays as it is now.
- **Bring mine back**: the file gets the last version made through Vaulthalla. That is an upload; from 1 GB or 1000 files on you
  see the provider's price first.

```bash
vh vault sync outside            # what waits for a decision
vh vault sync outside show 7     # the files of event 7
vh vault sync outside mine 7     # bring your versions back
```

What a decision replaces goes to the [trash](/vaults/trash), and so do the versions that aren't needed any more. These versions leave the
trash before anything that you deleted. When the trash can't take all of them, the page says so before you decide.

- **How long.** What fits into the limit stays until you decide: 25 GB for all vaults together (`vaults.smart_versioning.limit_gb` in
  `config.yaml`). A larger change stays for 24 hours, without the versions in between, and the server says so at once, after half the time and an hour before
  the end. **Keep until I decide** lifts that. The page says how much room that takes and how much the server has free.
- **The space is not reserved.** It counts as free everywhere. When a vault needs the room or the disk runs low, the versions go,
  even within the first hour: first the ordinary trash, then versions in between, then the oldest changes. The page says for
  which files that happened. What is there then stays.
- **What can't be kept** is listed plainly: files whose content was only in the bucket, and a bucket's version that was archived, too large
  or over the budget when this server's version replaced it.
- **How you hear of it.** Small changes only show up on the Sync page. When more than a tenth of a vault changes (at least 20 files),
  or when versions have an end, health, `vh status`, Desktop and an operator email tell you too, without the names of files.

:::callout[Without it]{variant="warning"}
With `limit_gb: 0` this server keeps nothing for such changes. `auto` then decides without a safety net: what it replaced is only
in the trash, for 24 hours.
:::

If a bucket is meant to be changed by one side only, `keep_local` or `keep_remote` says so better than `auto`.

### What Is Not Taken Over

`vh vault sync bucket <vault>` and the **Sync & cost** tab list objects that stay in the bucket only, and why:

- **Archived**: nothing is ever restored by itself, as that is billed.
- **No space**: this server has no room for it. The smallest files come first.
- **Over the budget**: it is larger than one sync may download.
- **Name**: no file here can have that name, such as `a//b`.

They are never deleted. What fits later is taken over later.

### A Bucket That Isn't The Same

When files are gone from the bucket and Vaulthalla's own index is gone too, it was emptied, made anew or replaced by another one.
This goes for encrypted buckets as well. Then nothing is removed here and nothing is sent, syncing with the bucket stops, and health
reports an error. You decide:

```bash
vh vault sync bucket <vault> --upload-again   # it was on purpose: upload every file again
vh vault remote detach <vault>                # keep the vault on this server only
```

First look at which files are lost. Files that were only in that bucket, and not on this server, can't be uploaded again.
`vh vault sync bucket <vault>` and the **Sync & cost** tab name them. If the provider kept versions, or you have another copy of the
bucket, put them back there before you choose. What is in the bucket already isn't uploaded again.

### After The Upgrade

- A `mirror` with another conflict policy than `keep_local` never uploaded some of its files. They are uploaded now, and the
  vault says how many and how large they are. This can cause traffic and storage costs.
- Files deleted from the bucket long ago can't be told from files that were never sent, so they are uploaded again.

## Resolving Conflicts

Under `ask`, a conflict is recorded once. If a side changes again, its details are updated, and if both sides become the same it
closes itself. Another setting settles the open conflicts in the next sync.

To resolve a conflict, list it and choose a decision:

```bash
vh sync resolve                                        # interactive, in a terminal
vh sync resolve --list [--vault <vault>] [--json]
vh sync resolve 12 13 --keep-local
vh sync resolve --vault photos --all --keep-remote --yes
```

`vh resolve` is a shortcut for `vh sync resolve`. In a terminal with no arguments it opens an interactive session. It lists open conflicts by vault, shows both sides' metadata, can show a text diff for small text files (which fetches the remote copy, one GET), and resolves one conflict or every conflict in a vault.

In the web console, the **Sync conflicts** button in the top bar and the **System > Sync conflicts** page appear while there are conflicts you can resolve. See [Web console](/web-console#sync-conflicts).

Resolving a conflict needs the vault permission `vault.sync.action.resolve_conflicts` and Overwrite on the file. Built-in vault roles that can trigger a sync (contributor, editor, manager, power user) include it, and upgrades grant it to every role that already had sync trigger. Admins get it through their vault globals. The vault owner gets it through their own role's self scope.

The other sync permissions work the same way: a vault role assigned to a user, or to a group the user belongs to, grants its `vault.sync.*` permissions (trigger a sync, view or edit sync settings, sign the encryption waiver) on that vault, in addition to whatever the admin vault globals grant.

Each conflict has two decisions:

::docs-table[Conflict decisions]{kind="terms"}
| Decision | Meaning |
| --- | --- |
| Keep local | Uploads the local copy over the remote object. |
| Keep remote | Downloads the remote object over the local copy, decrypted and re-sealed exactly like a sync download. |

A decision applies to the versions that were recorded. If either side changed since then, the resolution is refused and the conflict stays open; the next sync refreshes it, then decide again. Transfers count against the vault's S3 request budget and price budgets like sync does.

## Remote Index

S3/R2 vaults maintain a remote object index. The index lets Vaulthalla plan sync work without repeatedly scanning a large bucket.

The remote-index flow can use:

- A Vaulthalla manifest under `.vaulthalla/`.
- Local database index rows.
- S3 Inventory imports.
- S3 Event Notification ingestion, automatic with [Event-Driven Sync](/vaults/event-sync).
- Explicit reconcile scans.

`vh vault sync info <vault>` reports remote-index source, indexed time, manifest ETag, generated time, object count, and fresh or stale status.

If the local index is older than `max_remote_index_age` and the manifest cannot be refreshed, sync stalls instead of silently trusting stale data.

## Dry-Run

Run dry-run before raising budgets or syncing a large bucket:

```bash
vh vault sync dry-run <vault>
```

Default dry-run is local-index-only. It reads local state and the local remote index, builds a plan, and prints estimated request and traffic pressure. It does not invent a plan when no usable remote index exists.

::docs-table[vh vault sync dry-run options]{kind="options"}
| Option | Type | Default | Summary |
| --- | --- | --- | --- |
| `--refresh-index`, `--refresh-remote-index` | `flag` | | Refresh the remote index first. Use it only when you intentionally allow S3 work. |
| `--refresh-pricing` | `flag` | | Ask for a price catalog fetch in the background now. The dry-run prices from the catalog already cached. |
| `--no-pricing` | `flag` | | Skip price estimates. |

Dry-run output is the safest way to compare request budgets, price budgets, and planned body downloads before real sync work starts.

## Import S3 Inventory

For large existing buckets, import S3 Inventory instead of starting with a full bucket scan:

```bash
vh vault sync inventory <vault> --file inventory.csv
```

For CSVs without headers, provide a schema:

```bash
vh vault sync inventory <vault> \
  --file inventory.csv \
  --schema bucket,key,size,last_modified_date,etag,storage_class
```

Inventory import indexes object metadata and publishes the Vaulthalla manifest without downloading object bodies.

## Ingest S3 Events

For continuous, automatic event delivery from AWS S3 or Cloudflare R2, use [Event-Driven Sync](/vaults/event-sync).
To feed saved event notifications by hand, use event ingestion:

```bash
vh vault sync events <vault> --file s3-events.json
```

ObjectCreated events upsert remote-index rows. ObjectRemoved events delete rows. Sequencers prevent older events from overwriting newer index state when the provider supplies them. Manifest objects under `.vaulthalla/` are ignored.

## Reconcile

Reconcile performs an explicit ListObjectsV2 pass:

```bash
vh vault sync reconcile <vault> --allow-list-scan
```

:::callout[Up to 1.43.0: not for encrypted vaults]{variant="warning"}
In versions up to 1.43.0, a full listing leaves out of the bucket's manifest which content each object of an encrypted vault holds. This server isn't affected, but those versions can't open the files of a vault recovered from that bucket. Update first, then reconcile. If you have reconciled such a vault before, let it sync once after the update: that completes the manifest.
:::

Without `--allow-list-scan`, reconcile requires a configured LIST request budget on the sync policy. This prevents accidental unbounded scans on large buckets.

When a prior index exists, reconcile prints a rough estimate of one LIST request per 1,000 indexed objects. Use that estimate to set an appropriate `--s3-budget-list` value.

## Archive-Tier Objects

Files whose only copy is in an archive storage class (AWS `GLACIER` or `DEEP_ARCHIVE`) are listed but not downloaded.
Sync and dry-run output count them as skipped, and the rest of the pass goes on. Request a restore with
[`vh fs restore`](/cli/fs#vh-fs-restore). Once the provider has finished, a file is fetched when someone reads it; one
that this server has never downloaded also comes with the next pass if the vault's strategy wants it here. See [Archive tiers](/vaults/s3-r2-vaults#archive-tiers).

## Budget Stalls

When a request or downloaded-byte budget is exceeded, the sync event is marked `stalled` with a budget-related reason. This is expected protective behavior, not necessarily a service failure.

::docs-table[Sync stalls]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| Sync event is `stalled` with a budget-related reason | A request or downloaded-byte budget was exceeded. | Run `vh vault sync info <vault>` and `vh vault sync dry-run <vault>`, then raise the narrow exhausted budget field rather than switching to unlimited. See [Request Budgets](/cost-control/request-budgets). |
| Sync stalls on a stale remote index | The local index is older than `max_remote_index_age` and the manifest can't be refreshed. | Check `vh vault sync info <vault>` and fix why the manifest can't be refreshed (bucket reachable, credential valid), or raise `--max-remote-index-age`. |
| Planned body downloads are skipped | The objects are in an archive storage class. | Request a restore with `vh fs restore`, then sync again once it has finished ([Archive-Tier Objects](#archive-tier-objects)). |

