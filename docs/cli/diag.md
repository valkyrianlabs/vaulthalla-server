---
title: vh diag
navTitle: diag
description: Reference for vh diag - list the causes this server knows a fix for, and apply a fix it offers.
order: 128
status: published
tags:
  - cli
  - reference
---

# vh diag

`vh diag` shows the fixes this server knows and applies one that is offered. What it does by itself, and what it only offers:
[Automatic Fixes](/admin/automatic-fixes).

```bash
vh diag rules
vh diag fix system.storage.sync_failing
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh diag]{#vh-diag-commands kind="commands" from="cli:diag" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `rules` |  |  | read | The causes this server knows a fix for: what it does by itself, what it offers, which are switched off, and how often each was applied and helped. |
| `fix` | `<class\|run>` |  | destructive | Apply the fix that is offered for a finding or for a sync that failed. |

## `vh diag rules`

::usage[vh diag rules [--json]]

Each rule with its cause, what is done about it, and how it is known whether that helped. Needs `admin.stats.view`.

::docs-table[vh diag rules]{kind="options" from="cli:diag rules" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh diag fix`

::usage[vh diag fix <class|run> [--vault <vault>] [--rule <id>] [--json]]

Applies what is offered for a finding, named by its class as `vh health` prints it, or for one sync run, by its number in
`vh vault sync runs`. When several fixes are offered, it lists them and applies none: say which with `--vault` or `--rule`. It is
refused when nothing is offered any more.

It needs the permission to start a sync of the vault, and to edit the API key where its region changes. Whether it helped shows
with the next sync, in `vh health` and `vh health events`.

::docs-table[vh diag fix]{kind="options" from="cli:diag fix" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--vault <vault>` |  | `vault` |  | Only for this vault (its name or id), when several are concerned. |
| `--rule <id>` |  | `id` |  | Only this fix, when several are offered (`vh diag rules`). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |
