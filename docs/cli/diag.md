---
title: vh diag
navTitle: diag
description: Reference for vh diag - see what is wrong with its likely causes, look at one sync run or operation, at what happened around a time, at the redacted log and at the changed settings.
order: 127
status: published
tags:
  - cli
  - reference
---

# vh diag

`vh diag` helps to find out what is wrong. Every command only reads, leaves no event in the audit trail, and prints JSON with
`--json`. `vh diag` alone is `vh diag summary`.

```bash
vh diag
vh diag explain <finding>
vh diag run <id>
vh diag around <time>
vh diag logs --since 1h
```

How to go about it, who may run what, and what the log's redaction does: [Finding Out What Is Wrong](/troubleshooting/finding-out-what-is-wrong).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh diag]{#vh-diag-commands kind="commands" from="cli:diag" complete omit="--json"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `summary` |  |  | read | What is wrong now, the worst first, each with its most likely causes and the first place to look. |
| `explain` | `<finding>` |  | read | One finding: the numbers behind it, what it is about and why that failed, the likely causes with what speaks for each, and the first place to look. |
| `run` | `<id>` |  | read | One sync run: when, what it did, why it failed or stalled, and which kinds of operations failed in it. |
| `operation` | `<id>` | `op` | read | One move, copy or rename, or one upload through a share link: its state, its path and why it failed. |
| `around` | `<time>` |  | read | What happened around a time: starts and new versions, findings that began and ended, changed settings, and the sync runs at work then. |
| `logs` |  | `log` | read | The end of the server's log, redacted. |
| `config` |  |  | read | The settings of `config.yaml` that aren't at their defaults, and what the default is. |

::docs-table[vh diag]{kind="options" from="cli:diag" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON. |

## `vh diag summary`

::usage[vh diag summary [--json]]

::docs-table[vh diag summary]{kind="options" from="cli:diag summary" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON. |

## `vh diag explain`

::usage[vh diag explain <finding> [--json]]

`<finding>` is the finding's class, such as `system.storage.sync_failing`. One that isn't there now is refused: when it was, `vh health
events` says.

::docs-table[vh diag explain]{kind="options" from="cli:diag explain" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shape HealthFinding). |

## `vh diag run`

::usage[vh diag run <id> [--json]]

`vh vault sync runs <vault>` and `vh diag around` print the ids.

::docs-table[vh diag run]{kind="options" from="cli:diag run" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shape SyncRun, with the vault). |

## `vh diag operation`

::usage[vh diag operation <id> [--json]]

`<id>` is the `record_id` of a finding's subject in `vh diag explain --json`: a number, or for an upload through a share link a UUID.

::docs-table[vh diag operation]{kind="options" from="cli:diag operation" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON. |

## `vh diag around`

::usage[vh diag around <time> [--minutes <n>] [--json]]

`<time>` is a time ago (`30m`, `24h`, `7d`), `YYYY-MM-DD`, `"YYYY-MM-DD HH:MM"` (UTC), or Unix seconds. What is near in time isn't
necessarily the cause.

::docs-table[vh diag around]{kind="options" from="cli:diag around" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--minutes` |  | `n` | `30` | How many minutes before and after it (1..1440). |
| `--json` |  | `flag` |  | Print the result as JSON. |

## `vh diag logs`

::usage[vh diag logs [--since <time>] [--lines <n>] [--json]]

Names, addresses and paths are replaced and secrets removed:
[The Log Without Names And Secrets](/troubleshooting/finding-out-what-is-wrong#the-log-without-names-and-secrets).

::docs-table[vh diag logs]{kind="options" from="cli:diag logs" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--since` |  | `time` |  | From this time on, written as for `vh diag around`. |
| `--lines` |  | `n` | `200` | How many entries at most, the newest ones (1..2000). |
| `--json` |  | `flag` |  | Print the result as JSON. |

## `vh diag config`

::usage[vh diag config [--json]]

Of an address or a secret it says only that it is set.

::docs-table[vh diag config]{kind="options" from="cli:diag config" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON. |
