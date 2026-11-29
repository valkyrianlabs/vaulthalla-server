---
title: vh recovery and vh snapshot
navTitle: recovery, snapshot
description: Reference for vh recovery and vh snapshot - list, plan, restore and delete earlier versions of files, and take local snapshots.
order: 123
status: published
tags:
  - cli
  - reference
---

# vh recovery and vh snapshot

Earlier versions of files come from three places: local snapshots you take, local versions kept automatically when
local versioning is on, and the provider's own object versions (an AWS S3 bucket with versioning enabled, or a
Backblaze B2 bucket, which always keeps versions). Their ids are `snap-<id>`, `lv-<id>` and `pv-<id>`. A vault's
recovery settings (which of these it keeps) are [vh vault recovery](/cli/vault#vh-vault-recovery); undeleting a whole
vault is `vh vault restore`. See [File Recovery](/vaults/recovery) for how each kind of history works and what it
costs.

```bash
vh snapshot create <vault> <path> [--name <name>] [--json]
vh recovery list <vault> [path] [--refresh] [--snapshots-only|--versions-only|--provider-only] [--limit <n>] [--json]
vh recovery plan <vault> <path> --at <ISO-8601 time> [--prune] [--to <path>] [--json]
vh recovery restore <recovery-id> [--to <path>] [--yes] [--accept-unverified] [--json]
vh recovery restore <plan-id> --token <token> [--accept-unverified] [--json]
vh recovery costs <vault> [--json]
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Recovery Points

::docs-table[vh recovery]{#vh-recovery-commands kind="commands" from="cli:recovery" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<vault> <path>` | `ls, history` | read | Recovery points of a vault, or of one path (a file's history, or the points under a directory): snapshots, local versions and provider versions. |
| `inspect` | `<recovery_id>` | `info, show` | read | Details of one recovery point: what it holds, its key version, retention and whether it can be restored (and why not). |
| `plan` | `<source> <path>` | `preview` | read | Plan a restore without changing anything: per item create, overwrite, skip, conflict, remove or unavailable, the method, a request/cost estimate, warnings and blockers. |
| `restore` | `<plan>` | `apply` | destructive | Run a restore plan, or plan and run one for a recovery id. |
| `delete` | `<recovery_id>` | `remove, rm` | destructive | Delete a snapshot or a local version (filesystem Delete on its path). |
| `costs` | `<vault>` | `cost` | read | Estimated recovery costs for a vault: the provider versioning surcharge (separate from the current object storage), recovery operations and what is not modelled, with ranges, basis and catalog freshness. |

### `vh recovery list`

::usage[vh recovery list <vault> <path> [options]]

`recovery list` with a file path shows that file's history; `--refresh` lists the provider's versions of the path
first (metadata only). You only see points you can read.

::docs-table[vh recovery list]{kind="options" from="cli:recovery list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--limit` |  | `n` | `200` | At most N points. |
| `--refresh` |  | `flag` |  | List the provider's versions of the path first (metadata only, request-budgeted). |
| `--snapshots-only` |  | `flag` |  | Only local snapshots. |
| `--versions-only` |  | `flag` |  | Only local versions. |
| `--provider-only` |  | `flag` |  | Only provider versions. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh recovery inspect`

::usage[vh recovery inspect <recovery_id> [--json]]

::docs-table[vh recovery inspect]{kind="options" from="cli:recovery inspect" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh recovery plan`

::usage[vh recovery plan <source> <path> [--owner id|name] [--to <path>] [--at <time>] [--prune] [--json]]

`plan` changes nothing: it shows what each item would do (create, overwrite, skip, conflict, remove, unavailable),
the size and method, a provider request and cost estimate, warnings and blockers, and the plan id and token (valid 30
minutes). A plan with `--at` is a timestamp-based reconstruction from each file's version history, not an atomic
snapshot; only a local snapshot is taken in one pass. It needs an S3 vault with provider versions. `--prune` also
removes files that did not exist at that time.

::docs-table[vh recovery plan]{kind="options" from="cli:recovery plan" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--to` |  | `path` |  | Restore under this vault path instead of the original paths. |
| `--at` |  | `time` |  | Point in time: restore the state as of this ISO-8601 UTC time. |
| `--prune` |  | `flag` |  | Point in time: also remove files that did not exist at that time. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh recovery restore`

::usage[vh recovery restore <plan> [--token <token>] [--to <path>] [--yes] [--accept-unverified] [--json]]

`restore <recovery-id>` plans, shows the plan and asks before it runs; type `RESTORE` when anything is overwritten or
removed (a plain yes/no otherwise). `--yes` skips the question for scripts. A plan made with `vh recovery plan` runs
with its id and the `--token` it printed, which is the confirmation. Every item is authorized again, and a destination
that changed after the plan was made is reported as a conflict and left alone. Provider versions Vaulthalla did not
write need `--accept-unverified` (or type `UNVERIFIED`). The exit status is `1` when anything was not restored and `2`
when the restore was refused; run the plan again (`<plan-id> --token`) to resume an interrupted or partial restore.

::docs-table[vh recovery restore]{kind="options" from="cli:recovery restore" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--token` |  | `token` |  | The plan's token (from `vh recovery plan`); confirms without a prompt. |
| `--to` |  | `path` |  | Restore under this vault path instead of the original paths. |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |
| `--accept-unverified` |  | `flag` |  | Also restore provider versions Vaulthalla did not write. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh recovery delete`

::usage[vh recovery delete <recovery_id> [--yes]]

`recovery delete` removes snapshots and local versions (type `DELETE`, or `--yes`); provider versions are removed by
the bucket's retention, and a local version still waiting to be uploaded can't be deleted.

::docs-table[vh recovery delete]{kind="options" from="cli:recovery delete" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |

### `vh recovery costs`

::usage[vh recovery costs <vault> [--owner id|name] [--json]]

Shows the versioning surcharge separately from the current object storage, the cost of recovery operations and what
is not modelled, with ranges, the basis of each figure (observed, scenario or illustrative) and the price catalog's
freshness. A figure that can't be estimated says so and why; it is never shown as zero. The figures are computed on
the host and are estimates, not provider invoices.

::docs-table[vh recovery costs]{kind="options" from="cli:recovery costs" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## Snapshots

Snapshots need the recovery mode `local-snapshots` (`vh vault recovery set <vault> --mode local-snapshots`).

::docs-table[vh snapshot]{#vh-snapshot-commands kind="commands" from="cli:snapshot" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `create` | `<vault> <path>` | `new, take` | write | Take a named local snapshot of a file or directory tree. |
| `list` | `<vault> <path>` | `ls` | read | List a vault's snapshots, or those taken of a path (the path is optional). |
| `delete` | `<snapshot_id>` | `remove, rm` | destructive | Delete a snapshot (filesystem Delete on its path). |

### `vh snapshot create`

::usage[vh snapshot create <vault> <path> [--owner id|name] [--name <name>] [--json]]

::docs-table[vh snapshot create]{kind="options" from="cli:snapshot create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--name` |  | `name` |  | A name for the snapshot. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh snapshot list`

::usage[vh snapshot list <vault> <path> [--owner id|name] [--json]]

::docs-table[vh snapshot list]{kind="options" from="cli:snapshot list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh snapshot delete`

::usage[vh snapshot delete <snapshot_id> [--yes]]

::docs-table[vh snapshot delete]{kind="options" from="cli:snapshot delete" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |
