---
title: vh audit
navTitle: audit
description: Reference for vh audit - list, verify and export the tamper-evident audit trail.
order: 127
status: published
tags:
  - cli
  - reference
---

# vh audit

`vh audit` reads the tamper-evident audit trail: who did what, hash-chained and signed. All three commands need the
**view audits** admin permission and are themselves recorded. Dates are `YYYY-MM-DD` (UTC) or Unix seconds. See
[Audit Trail](/admin/audit-trail).

```bash
vh audit list [--action <prefix>] [--since <date>] [--until <date>] [--limit <n>] [--json]
vh audit verify [--json]
vh audit export [--since <date>] [--until <date>] > audit.ndjson
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh audit]{#vh-audit-commands kind="commands" from="cli:audit" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls, show` | read | Recent audit events, newest first. |
| `verify` |  | `check` | read | Recompute the audit hash chain and check every signed head. |
| `export` |  |  | read | Write events as NDJSON (vh-audit-export-v1) to stdout, with their hashes and the signed heads that cover them, so the file verifies offline (tools/audit/verify_export.py). |

## `vh audit list`

::usage[vh audit list [options]]

::docs-table[vh audit list]{kind="options" from="cli:audit list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--action` |  | `prefix` |  | Only actions starting with this ("auth.", "rbac."). |
| `--limit` |  | `n` | `50` | How many events (1..1000). |
| `--device` |  | `number` |  | Only one paired device: what it did (under whatever scope) and what was done to it; its number from `vh device list --all`. |
| `--grant` |  | `id` |  | Only one connector grant: its tool calls and its own events; its id. |
| `--since` |  | `time` |  | From this time: YYYY-MM-DD (UTC) or Unix seconds. |
| `--until` |  | `time` |  | Before this time: YYYY-MM-DD (UTC) or Unix seconds. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh audit verify`

::usage[vh audit verify [--json]]

`verify` exits with status 1 when the trail was altered; the output names the first bad event.

::docs-table[vh audit verify]{kind="options" from="cli:audit verify" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh audit export`

::usage[vh audit export [--since <time>] [--until <time>]]

::docs-table[vh audit export]{kind="options" from="cli:audit export" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--since` |  | `time` |  | From this time: YYYY-MM-DD (UTC) or Unix seconds. |
| `--until` |  | `time` |  | Before this time: YYYY-MM-DD (UTC) or Unix seconds. |
