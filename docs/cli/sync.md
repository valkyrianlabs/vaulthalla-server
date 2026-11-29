---
title: vh sync and vh resolve
navTitle: sync, resolve
description: Reference for vh sync resolve and vh resolve - deciding sync conflicts recorded under the ask policy.
order: 121
status: published
tags:
  - cli
  - reference
---

# vh sync and vh resolve

Conflicts recorded under the `ask` policy (S3/R2 vaults) wait for a decision while everything else keeps syncing. A
vault's sync settings and runs are [vh vault sync](/cli/vault#vh-vault-sync).

```bash
vh sync resolve                                         # interactive session (needs a terminal)
vh sync resolve --list [--vault <vault>] [--json]
vh sync resolve <id>... --keep-local | --keep-remote [--json]
vh sync resolve --vault <vault> --all --keep-local | --keep-remote [--yes]
```

Keep local uploads the local copy over the remote object; keep remote downloads the remote object over the local copy.
A decision needs `vault.sync.action.resolve_conflicts` and Overwrite on the file, and is refused when either side
changed since the conflict was recorded. Exit status is 2 when any conflict was not resolved; each one is reported with
its reason. Without a terminal, `--all` needs `--yes`. See [Resolving Conflicts](/vaults/sync#resolving-conflicts).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Sync Conflicts

::docs-table[vh sync]{#vh-sync-commands kind="commands" from="cli:sync" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `resolve` |  |  | destructive | Resolve sync conflicts recorded under the 'ask' conflict policy (S3/R2 vaults). |

### `vh sync resolve`

::usage[vh sync resolve [options]]

::docs-table[vh sync resolve]{kind="options" from="cli:sync resolve" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--vault` | `-v` | `vault` |  | Only this vault (ID or name). |
| `--keep-local` | `--local` | `flag` |  | Keep the local copy: upload it over the remote object. |
| `--keep-remote` | `--remote` | `flag` |  | Keep the remote copy: download it over the local copy. |
| `--list` | `-l` | `flag` |  | List open conflicts and exit. |
| `--all` |  | `flag` |  | Every open conflict in --vault (needs --vault and a decision). |
| `--yes` | `-y` | `flag` |  | Do not ask before resolving with --all. |
| `--json` | `-j` | `flag` |  | Print JSON (the ws sync.conflicts.* shapes). |

## `vh resolve`

::usage[vh resolve [options]]

`vh resolve` is a shortcut for `vh sync resolve` and takes the same arguments.

::docs-table[vh resolve]{kind="options" from="cli:resolve" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--vault` | `-v` | `vault` |  | Only this vault (ID or name). |
| `--keep-local` | `--local` | `flag` |  | Keep the local copy: upload it over the remote object. |
| `--keep-remote` | `--remote` | `flag` |  | Keep the remote copy: download it over the local copy. |
| `--list` | `-l` | `flag` |  | List open conflicts and exit. |
| `--all` |  | `flag` |  | Every open conflict in --vault (needs --vault and a decision). |
| `--yes` | `-y` | `flag` |  | Do not ask before resolving with --all. |
| `--json` | `-j` | `flag` |  | Print JSON (the ws sync.conflicts.* shapes). |
