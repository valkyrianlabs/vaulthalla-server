---
title: Server Health
navTitle: Server Health
description: The health findings a Vaulthalla server reports, what each one means and where to look, and how to acknowledge or silence them from the CLI and the web console.
order: 8
status: published
tags:
  - admin
  - health
  - monitoring
---

# Server Health

The server reports what is wrong as **health findings**: a database it can't reach, worker pools under pressure, a
budget that blocked syncs. Each finding has a stable **class** (such as `system.fuse.error_rate_high`), a severity
(warning or error), the numbers behind it and what to try. An operator can **acknowledge** a finding ("I have seen this") or **silence**
a class ("stop telling me about this"). Nothing is hidden or made to look healthy: a silenced error is still an error.

```bash
vh health                          # the findings, why, and what to try; exit 0, 1 or 2
vh health events --since 24h       # what happened, newest first
vh health ack <class>              # I have seen this
vh health silence <class> --for 24h
vh health unsilence <class>
```

In the web console: **System › Health**. The **Overview** says in one line whether something needs attention and lists the
findings, worst first, with **Acknowledge**, **Silence…** and a link to the page that helps. Select a finding to see what it
is about, since when, and a chart of the last 24 hours. Silences are folded away at the end of the page, with **Turn back on**.
Below the findings, one row each shows how Runtime, Filesystem, Storage, Database, Operations, Sync and Cost are doing.
The page of each part repeats its findings with the values behind them. Select any trend to see it over up to 30 days.
From a finding about failed operations, each failure named leads to its record; a failed sync marked on a trend leads to its run on the
vault's **Sync & cost** tab.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Acknowledge Or Silence

::docs-table[Acknowledge and silence]{kind="generic"}
| | Acknowledge | Silence |
| --- | --- | --- |
| Means | "I have seen this" | "Stop telling me about this" |
| Applies to | The finding that is active now | A class of finding, active or not |
| Ends | By itself, when the finding clears or gets worse | When its time runs out (`--for 30m`, `24h`, `7d`; the console offers 1 hour, 24 hours, 7 days) or when turned back on; without a time, until turned back on |
| Covers a worse severity | No | No: `--severity warning` silences warnings only, and an error of that class still asks for a person |
| Note | Optional, up to 500 characters (`--note`) | Optional, up to 500 characters (`--note`) |
| Undo | `vh health unsilence <class>` | `vh health unsilence <class>` (console: **Turn back on**) |

The server keeps this state, so every operator, `vh` and every paired Mac see the same thing. Each change is recorded
in the [audit trail](/admin/audit-trail) (`health.finding.acknowledge`, `.silence`, `.unsilence`) with who did it.

## Why A Finding Is There

`vh health` shows under each finding:

- **The numbers that raised it**, with the limit they passed and the time they cover, such as "Failed filesystem operations:
  5.3% in the last hour (reported above 2%)".
- **What it is about:** which vaults, worker pools, services, errors or backlogs, and what each one has to say. Files are
  counted, never named. Two owners can have a vault of the same name: such a vault is told with its owner, as `photos (bob's)`.
- **Since when** it is open, and how often it began within the last 7 days if more than once.
- **What to try**, and commands to look closer. They only read. Run them on the server; Vaulthalla never runs one by itself.

```text
warning  system.db.warning  2 database deadlocks in the last 24 hours.
    Database deadlocks: 2 in the last 24 hours
    since 2026-12-30 14:05 UTC, the third time in 7 days
    - See which connections are open, in PostgreSQL's pg_stat_activity.
```

What can't be measured is unknown and says so. When a check can't run, the finding it raised before is neither ended nor
renewed until it runs again.

## What Happened Near A Time

`vh health events` lists what happened on the server, newest first: Vaulthalla started or its version changed, a finding
began, changed its severity or ended, a sync failed, and the configuration was changed.

```bash
vh health events --since 7d
vh health events --since "2026-12-30 14:00" --until "2026-12-30 16:00"
```

A changed setting is told by its name in `config.yaml` with its old and its new value, such as
`cooper changed device_server.remote from off to on`. The value of a secret is left out.
A vault's setting is told with the vault, such as `cooper changed vault 'Photos' (4): quota from 10GB to 20GB`.

`vh vault sync runs <vault>` lists the runs of one vault, with what each did and the error it ended with.

`vh health events` says what happened near a time, not what caused what. Findings are checked every minute, whether or not anybody looks, so
the times are exact to about a minute. Findings and starts are kept for 90 days from the upgrade that brought this list on
(less of a finding that comes and goes all the time); syncs and configuration changes as long as the sync history and the
[audit trail](/admin/audit-trail) keep them. Configuration changes are shown to accounts that may see the audit trail
(`admin.audits.view`), and each look at them is recorded there.

## What Changes And What Doesn't

- The Health pages, `overall_status` and the error and warning counts keep the true status: a silenced error is still
  an error there, listed as silenced with who did it and until when.
- The health badge in the console's top bar counts only what nobody has acknowledged or silenced, and says "Nothing new"
  when everything has been seen.
- `vh health` exits by what is still **unattended**, so it can drive a monitoring check:

::docs-table[vh health exit status]{kind="exit-codes"}
| Code | Meaning |
| --- | --- |
| `0` | Nothing asks for a person. |
| `1` | An unattended warning. |
| `2` | An unattended error. |

## Who May

::docs-table[Health permissions]{kind="generic"}
| Action | Needs |
| --- | --- |
| See findings and events (`vh health`, `vh health events`, the Health pages) | `admin.stats.view`; configuration changes among the events also `admin.audits.view` |
| Acknowledge, silence, turn back on | `admin.stats.manage` (the built-in `super_admin` role has it; add it to another admin role with `--allow-stats-manage`) |
| AI agents and scoped devices | Read findings only, never change their state |

See [Users, Groups And Roles](/admin/users-groups-roles).

## Findings And Where To Look

The class is what `vh health ack` and `vh health silence` take. The last column is the console page each finding links
to.

::docs-table[Health finding classes]{kind="generic"}
| Class | Finding | Worst severity | Where to look |
| --- | --- | --- | --- |
| `system.health.services` | A background service is not running; the message names it. An error if none is registered at all | error | Health › Runtime |
| `system.health.components` | Part of the server did not start; the message names it. An error if storage, sign-in and sessions are all missing | error | Health › Runtime |
| `system.health.database` | The server can't reach its database or reconnecting keeps failing (an error), or lost connections are not replaced yet (a warning) | error | Health › Runtime |
| `system.health.listeners` | A listener that is turned on takes no connections: the console's, previews and downloads, or the S3 gateway | warning | Health › Runtime |
| `system.health.fuse_missing` | The filesystem is not mounted | warning | Health › Runtime |
| `system.health.vaults_unavailable` | A vault can't be opened on this server, for example since its key can't be read; each vault with its reason | warning | Health › Runtime |
| `system.health.recovery_material` | A vault can't be recovered if this server is lost, as no key was saved elsewhere ([Backup And Recovery](/vaults/backup-and-recovery)) | warning | Health › Runtime |
| `system.health.manifest_unpublishable` | A bucket can't take its vault's encrypted index safely, so syncing waits | warning | Health › Runtime |
| `system.health.remote_attach_failed` | Moving a vault into a bucket failed; its files are still here | warning | Health › Runtime |
| `system.health.remote_detach_failed` | Moving a vault out of its bucket failed; it still syncs as before | warning | Health › Runtime |
| `system.health.remote_read_only` | A bucket is read only, and changes wait | warning | Health › Runtime |
| `system.health.remote_unavailable` | A bucket is paused or its access is off | warning | Health › Runtime |
| `system.health.account_key` | The linked account's recovery key needs a decision | warning | Health › Runtime |
| `system.health.managed_storage` | Managed storage of the linked account needs attention | warning | Health › Runtime |
| `system.health.sealed_secrets` | The server's sealed secrets don't match the policy, or no backup of them was made | warning | Health › Runtime |
| `system.threadpools.pressured` | Worker pools are under pressure | warning | Health › Runtime |
| `system.threadpools.saturated` | Worker pools are saturated | error | Health › Runtime |
| `system.threadpools.degraded` | A worker pool is degraded | error | Health › Runtime |
| `system.connections.unauthenticated_critical` | Unauthenticated connections are piling up | error | Health › Runtime |
| `system.connections.unknown` | Connection state is unavailable | warning | Health › Runtime |
| `system.fuse.error_rate_high` | Filesystem errors are high: more than 10% of the operations of the last hour failed for no expected reason (100 operations at least) | error | Health › Filesystem |
| `system.fuse.error_rate_elevated` | Filesystem errors are elevated: more than 2% of them | warning | Health › Filesystem |
| `system.storage.error_vaults` | A vault's storage is in error | error | Health › Storage |
| `system.storage.degraded_vaults` | A vault's storage is degraded | warning | Health › Storage |
| `system.storage.sync_failing` | A vault keeps failing to sync: its last three finished passes all failed. The finding names each vault with its [failure code](/admin/failure-codes) | error | Health › Storage |
| `system.storage.sync_stalling` | A vault's syncs keep stopping early, such as at its [request limit](/cost-control/request-budgets): the last three of a bucket all stalled. The finding names the vault, the reason and its [failure code](/admin/failure-codes). A stall that another finding reports, such as files that wait for your decision, isn't told here again | warning | Health › Storage |
| `system.storage.sync_stands_still` | A sync runs but has moved nothing for an hour. The finding offers to [restart it](/admin/automatic-fixes#what-it-offers) | warning | Health › Storage |
| `system.storage.bucket_ahead` | An encrypted vault's bucket holds a newer state than this server remembers: the server was restored from an older backup, or another one runs with a copy of its database, and it can't prove which. Nothing is written to that bucket until someone answers, once for all vaults ([Buckets That Have Moved On](/vaults/backup-and-recovery#buckets-that-have-moved-on)) | error | Health › Storage |
| `system.storage.low_disk` | Less of this server's disk is free than `trash.low_space`, or files left the [trash](/vaults/trash#when-the-disk-is-low) early for it within the last day. The message says how much is free and how much went. An error once so little is left (`disk.keep_free`) that new files are refused | error | Health › Storage |
| `system.storage.outside_changes` | Much of a vault was [changed in its bucket without Vaulthalla](/vaults/sync#smart-versioning), or the versions this server kept of it end soon or had to go. The message says how many files and until when | warning | Sync |
| `system.storage.local_limit_unmet` | A vault keeps more on this server's disk than its [local limit](/vaults/s3-r2-vaults#a-limit-for-this-servers-disk), and nothing else may be freed. No file is at risk; the message says how to list what stays and why | warning | Health › Storage |
| `system.storage.bucket_stopped` | A vault's bucket [isn't the one it knew](/vaults/sync#a-bucket-that-isnt-the-same): files are gone from it, and Vaulthalla's own index too. Syncing with it stopped, and nothing was removed here. Files that only this bucket had are reported as lost | error | Health › Storage |
| `system.storage.files_unsent` | Files wait and aren't sent to their bucket, such as [conflicts](/vaults/sync#resolving-conflicts) under `ask` | warning | Health › Storage |
| `system.storage.never_sent` | A vault uploads files that were [never sent](/vaults/sync#after-the-upgrade) before. Goes by itself | warning | Health › Storage |
| `system.storage.server_joined` | Another server joined a vault within the last week: what is changed or deleted there happens here, too. Goes by itself | warning | Health › Storage |
| `system.storage.opaque_copy_behind` | An opaque copy of one of this server's vaults has failed and waits on a person (an error, at once), or has not been current for more than a day while publishing is retried (a warning) | error | Linked servers › Mirrored vaults |
| `system.storage.opaque_copy_removed` | The server that held an opaque copy of one of this server's vaults removed it; nothing is published there any more. Cleared once the vault is offered to that server again and accepted | error | Linked servers › Mirrored vaults |
| `system.storage.aws_credentials_failing` | AWS refuses the [IAM Roles Anywhere](/vaults/aws-roles-anywhere#when-aws-refuses) sign-in of an API key or SES email: a warning while the last session still works, then an error | error | Health › Storage |
| `system.storage.aws_certificate_expiring` | A certificate file expires within 14 days, or this server's AWS certificate authority within 90; an error once expired | error | Health › Storage |
| `system.storage.aws_access_keys` | Long-lived AWS access keys are in use; the message names the command that converts each one | warning | Provider credentials |
| `system.storage.no_vaults` | No vault storage is available | warning | Health › Storage |
| `system.db.disconnected` | The database is unreachable | error | Health › Database |
| `system.db.critical` | The database is in a critical state: 95% of its connections are in use, or a transaction has been open for a day | error | Health › Database |
| `system.db.warning` | The database needs attention: 80% of its connections are in use, a transaction has been open for an hour, or there was a deadlock in the last 24 hours. How well PostgreSQL caches is shown, but never a finding | warning | Health › Database |
| `system.retention.overdue` | Cleanup is overdue | error | Health › Storage |
| `system.retention.warning` | Records are past their cleanup time, and the cleanups of the last two days (for the trash, of the last day) left them | warning | Health › Storage |
| `system.retention.unknown` | Retention state is unavailable | warning | Health › Storage |
| `system.operations.stalled` | An operation or upload has stalled | error | Health › Activity |
| `system.operations.failed_recent` | Operations failed in the last day | warning | Health › Activity |
| `system.pricing.blocked` | A budget blocked syncs | error | Cost control |
| `system.pricing.warnings` | Budget warnings are waiting | warning | Cost control |
| `system.pricing.vault_overage` | A vault is heading over budget | warning | Cost control |
| `system.pricing.critical_alerts` | Critical budget alerts are waiting | error | Cost control |
| `system.pricing.catalog` | The price catalog needs attention | warning | Cost control |
| `system.pricing.source_undecided` | A pricing source has not been chosen | warning | Settings › Price catalog |
| `system.pricing.price_bot_unavailable` | This server's own price bot cannot run | warning | Settings › Price catalog |
| `system.pricing.price_bot_crashing` | This server's own price bot keeps crashing | warning | Settings › Price catalog |
| `system.pricing.price_bot_config_refused` | This server's own price bot refused its configuration | warning | Settings › Price catalog |
| `system.pricing.pending_overrides` | Budget override requests are waiting | warning | Cost control |
| `<card>.unavailable`, such as `system.storage.unavailable` | A part of the server's health could not be checked; the message says why. Most often the database is unreachable, which has a finding of its own | warning | The card's page |

`system.pricing.source_undecided` appears once per server while it has S3 storage and no
[pricing source](/reference/configuration#pricing-source) is chosen; it clears when you choose one or turn pricing off.

The three price bot findings concern [the server's own price bot](/reference/configuration#managed-price-bot)
and appear only while it is needed (pricing enabled, a source chosen, an S3 vault priced) and never on macOS:
`price_bot_unavailable` when `vaulthalla-price-bot` is missing, not owned by root or writable by others, speaks another
runtime contract (including an upgraded executable that cannot run, while the old one is kept), does not or cannot confine
itself (Landlock and seccomp), refused its arguments,
or the server's price signing key cannot be read; `price_bot_crashing` after three crashes in a row (it keeps being
restarted after a growing delay); `price_bot_config_refused` when it exited with a configuration error and waits for
the executable or its configuration to change. `vh pricing status` gives the reason.

Before 1.46.0, one class, `system.health.unhealthy`, stood for all the `system.health.*` checks but the filesystem's. The upgrade
removes it with its silence or acknowledgement, as the server can't know which check was meant: silence the one you mean.

Queued or running work is normal and never a finding: the Operations card only counts it. For what to do next, see
[Linux Troubleshooting](/linux/troubleshooting), [macOS Troubleshooting](/macos/troubleshooting),
[General Troubleshooting](/troubleshooting/general-troubleshooting) and [Cost Control](/cost-control).

## Paired Macs And Other Clients

A client that subscribes (`health.subscribe`, the `health.push` capability) is told within 15 seconds when a finding
appears, clears or changes, and at once when someone acknowledges, silences or turns one back on. An account that can no
longer see the findings is told nothing more about them. The evidence, the explanations and `health.events.list` come with the
`health.evidence` capability; a client that doesn't know them shows the findings as before. With `health.drilldown`, a client can
go from a finding to the failed operation it is about, and read a vault's sync runs and trends with their lowest and highest values. See [WebSocket Protocol](/reference/ws-protocol).

Why a sync, an operation or an upload failed has a code of its own in the finding: [Failure Codes](/admin/failure-codes).
What is most likely behind a finding, and how to go on from there: [Finding Out What Is Wrong](/troubleshooting/finding-out-what-is-wrong).
Command reference: [vh health](/cli/health) and [vh diag](/cli/diag).
