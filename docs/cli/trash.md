---
title: vh trash
navTitle: trash
description: Reference for vh trash - list deleted and replaced files, restore them, delete them for good, and set how long they stay.
order: 122
status: published
tags:
  - cli
  - reference
---

# vh trash

`vh trash` works on the deleted and replaced files of a vault. They stay in its trash for a time, 24 hours unless you
change it, and can be brought back until it is over. You see and restore the files you could see and write before, and
delete for good only those you may delete.

```bash
vh trash list photos
vh trash restore photos 118
vh trash empty photos --all
vh trash keep photos 7d
```

What goes into the trash, what a full disk changes, and what buckets charge: [The Trash](/vaults/trash).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh trash]{#vh-trash-commands kind="commands" from="cli:trash" keep="list:args,empty:args,keep:args" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<vault> [path]` | `ls` | read | What is in a vault's trash, the newest first: who deleted it, how much time it has left, and where its content is. |
| `restore` | `<vault> <id>` | `undelete` | write | Put files back where they were. |
| `empty` | `<vault> [id]` | `purge` | destructive | Delete files in the trash for good, here and in every bucket of the vault. |
| `keep` | `<vault> [time]` | `time` | write | Show or set how long a deleted or replaced file stays in a vault's trash. |

## `vh trash list`

::usage[vh trash list <vault> [path] [--owner id|name] [--before <id>] [--json]]

Prints an id, the time left, the size, and the old path of each file. A line below says so when the content is not on
this server: in a bucket (with the price of downloading it, when prices are known) or archived in one. A listing shows
200 files; the last line names the `--before` for the next ones.

::docs-table[vh trash list]{kind="options" from="cli:trash list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--before` |  | `id` |  | Go on before this id. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh trash restore`

::usage[vh trash restore <vault> <id>... [--owner id|name] [--in-place] [--json]]

Folders that are gone are made again. If another file has the name by now, the restored one comes back beside it, as
`name (restored).ext`. Nothing is replaced. Exit status `1` when a file could not be restored.

What a file held before it was replaced ("old content" in the listing) comes back beside the file too. With `--in-place` it
goes back into the file, and what that holds now goes into the trash.

::docs-table[vh trash restore]{kind="options" from="cli:trash restore" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--in-place` |  | `flag` |  | Put replaced content back into its file. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh trash empty`

::usage[vh trash empty <vault> <id>...|--all [--owner id|name] [--yes]]

Asks first, and says what a bucket still bills for files that leave an archive tier early.

::docs-table[vh trash empty]{kind="options" from="cli:trash empty" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--all` |  | `flag` |  | Everything in this vault's trash that you may delete. |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |

## `vh trash keep`

::usage[vh trash keep <vault> [90m|12h|7d|off|default] [--owner id|name] [--yes] [--json]]

Without a time it prints the setting. `default` follows the server's `trash.keep_hours`. `off` turns the trash of the
vault off; vaults that sync with their bucket in both directions (`cache` and `sync`) keep files for at least an hour.
Less time than now asks first: files that have waited longer go with the next sync.

::docs-table[vh trash keep]{kind="options" from="cli:trash keep" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |
