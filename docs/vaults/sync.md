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
| Sync now | `vh vault sync <vault>` | |
| Show policy and remote-index state | `vh vault sync info <vault>` | Source, indexed time, manifest ETag, generated time, object count, fresh or stale. |
| Change the policy | `vh vault sync set <vault> --interval 15m` | Also `--on-sync-conflict` (not for a mirror), `--sync-strategy` and `--max-remote-index-age` for S3/R2 vaults. |
| Plan without syncing | `vh vault sync dry-run <vault>` | [Dry-Run](#dry-run) |
| Index a large existing bucket | `vh vault sync inventory <vault> --file inventory.csv` | [Import S3 Inventory](#import-s3-inventory) |
| Feed saved event notifications | `vh vault sync events <vault> --file s3-events.json` | [Ingest S3 Events](#ingest-s3-events) |
| List the bucket once | `vh vault sync reconcile <vault> --allow-list-scan` | [Reconcile](#reconcile) |
| Confirm a mirror that waits | `vh vault sync mirror <vault>` | [A Mirror That Waits For You](#a-mirror-that-waits-for-you) |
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
| `hybrid` | You want to choose by folder what is on this server and what is in the cloud only. | [One way](#vaults-that-go-one-way), like a mirror. See [Hybrid Vaults](/vaults/s3-r2-vaults#hybrid-vaults). |
| `cache` | You want a local working cache over a bucket. | Remote objects can be indexed without downloading every body. Bodies are fetched when accessed or planned. |
| `sync` | Local and remote should both accept changes. | Changes on either side can be propagated according to the conflict policy. |
| `mirror` | The bucket should be a copy of the vault. | [One way](#vaults-that-go-one-way): the bucket is made to hold exactly the vault's files. |

Choose the strategy before connecting Vaulthalla to a bucket with existing data. Use dry-run and request budgets to understand planned work. Local vaults have no strategy; their only sync setting is the conflict policy below.

A vault created without a strategy or conflict policy gets the operator's defaults, `vaults.s3.default_remote_sync_strategy` (`hybrid` unless changed, and `cache` for a vault without upstream encryption) and `vaults.s3.default_remote_conflict_policy` (`ask` unless changed); see [Configuration](/reference/configuration#vault-defaults).

## Vaults That Go One Way

In a `mirror` or `hybrid` vault this server decides what the vault holds, and the bucket follows. New and changed files are
uploaded, and nothing on the server is ever replaced or removed because of what is in the bucket. So these vaults have no
conflicts and no conflict policy. A mirror has every file on this server. A hybrid vault downloads one only when somebody opens
it or stores its folder on disk again.

::docs-table[What happens when something else changes the bucket]{kind="generic"}
| In the bucket, somebody | The vault, on its next round |
| --- | --- |
| overwrites one of the vault's objects | uploads the vault's file again |
| deletes one of the vault's objects | uploads the vault's file again |
| adds an object | deletes it when the vault keeps its files' own names in the bucket. In an encrypted vault it stays where it is, and is never taken over |

A file of a hybrid vault that is in the bucket only can't be uploaded again. If its object is deleted or overwritten there, the
file stays listed and health reports it as lost.

It is the same with and without [event notifications](/vaults/event-sync); they only make it faster. The **Sync** page counts
what was put back and what was deleted in the last 30 days. If the bucket keeps versions, what was overwritten or deleted is
still among them.

To take changes from the bucket, use the strategy `sync` or `cache` instead.

### A Mirror That Waits For You

A mirror leaves alone what this server didn't put into the bucket until you have seen what would happen to it, when

- it was a mirror before version 1.44 with another conflict policy than `keep_local`, or
- the vault became a mirror while its bucket held something else.

::docs-table[What a waiting mirror does]{kind="generic"}
| It was | Until you confirm |
| --- | --- |
| `ask` or `keep_newest` | New, changed and missing files are uploaded. Nothing else in the bucket is replaced or deleted. |
| `keep_remote` | The bucket was in charge, and a mirror goes the other way. Nothing is uploaded, and nothing is replaced or deleted on either side. New objects are still downloaded. |

Health, `vh status` and the vault's **Sync & cost** tab say so. List what would happen, and confirm exactly that list:

```bash
vh vault sync mirror <vault>
vh vault sync mirror <vault> --confirm <code>
```

The list comes from what the server knows of the bucket and makes no request to the provider. If something changes before you
confirm, the code is refused and you look again. It takes the rights to change the vault and its sync settings. An encrypted
vault with nothing to confirm stops waiting by itself after its next round.

Mirrors with `keep_local` stay as they are: they always worked this way.

## Conflict Policies

Local vaults use `overwrite`, `keep_both` or `ask` ([Local Vaults](/vaults/local-vaults#sync-behavior)). S3/R2 vaults with the strategies `sync` and `cache` use these:

::docs-table[S3/R2 conflict policies]{kind="generic"}
| Policy | When a file differs on both sides |
| --- | --- |
| `ask` (default for new vaults) | The conflict is recorded and that file waits for a decision. Everything else keeps syncing. |
| `keep_local` | The local copy is uploaded over the remote object. |
| `keep_remote` | The remote object is downloaded over the local copy. |
| `keep_newest` | The copy modified last wins. Without timestamps on both sides it falls back to `ask`. |

Under `ask`, only a real two-sided change is a conflict. Each pass compares both sides with what they were when they last agreed (Vaulthalla records that after every sync of the file):

- A file changed only locally is uploaded.
- A file changed only in the bucket is downloaded.
- A file changed on both sides is recorded as a conflict, once. Later passes refresh the recorded details if a side changes again, and never add a second open conflict for the same file.
- If both sides become identical again, the open conflict closes itself.

A file that has never been synced by a version that records this (for example, files synced before an upgrade) has nothing to compare against, so a difference on it is recorded as a conflict too. Resolve it once and later changes are classified normally.

The `keep_*` policies settle every content difference themselves, as before. A file that neither side changed since it was last synced is left alone under every policy. If you switch a vault from `ask` to a `keep_*` policy, its open conflicts are settled by the next sync with that policy.

## Resolving Conflicts

To resolve a conflict, list it and choose a decision:

```bash
vh sync resolve                                        # interactive, in a terminal
vh sync resolve --list [--vault <vault>] [--json]
vh sync resolve 12 13 --keep-local
vh sync resolve --vault photos --all --keep-remote --yes
```

`vh resolve` is a shortcut for `vh sync resolve`. In a terminal with no arguments it opens an interactive session. It lists open conflicts by vault, shows both sides' metadata, can show a text diff for small text files (which fetches the remote copy, one GET), and resolves one conflict or every conflict in a vault.

In the web console, the **Sync Conflicts** button in the top bar and the **System > Sync Conflicts** page appear while there are conflicts you can resolve. See [Web console](/web-console#sync-conflicts).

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

