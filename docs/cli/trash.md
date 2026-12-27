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
change it, and can be brought back until it is over, or until the trash needs the room. You see and restore the files you could see and write before, and
delete for good only those you may delete.

```bash
vh trash list photos
vh trash restore photos 118
vh trash empty photos --all
vh trash keep photos 7d
vh trash server
```

What goes into the trash, how much of the disk it may take, and what buckets charge: [The Trash](/vaults/trash).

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
| `server` |  | `status` | write | The trash of all vaults together: what it takes of this server's disk and of the buckets, how much of the disk is free, and the server's settings (trash in config.yaml). |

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

::usage[vh trash keep <vault> [90m|12h|7d|off|default] [--max-size 20GB|default] [--owner id|name] [--yes] [--json]]

Without a time it prints the setting. `default` follows the server's `trash.keep`, also when that changes later. `off` turns
the trash of a vault without a bucket off. A vault with a bucket keeps files for at least an hour, and what somebody deletes or
replaces in the bucket itself for at least 24 hours. `--max-size` gives the vault's trash a limit of its own, below the server's.
What would end the time of files asks first and says how many go with the next sync.

::docs-table[vh trash keep]{kind="options" from="cli:trash keep" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--max-size` |  | `size` |  | What this vault's trash may take of the server's disk: 20GB, or default for only the server's limit. |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh trash server`

::usage[vh trash server [--keep 90m|2h|7d|off] [--max-size 5%|200GB|off] [--low-space 10%|50GB] [--yes] [--json]]

Prints how large the disk is and how much of it is free, what the trash of all vaults takes there and in the buckets, the
settings, and each vault that has something in its trash. It needs the permission to view system statistics.

With an option it changes `trash` in `config.yaml`, which counts at once and without a restart. Only super admins can. A
shorter time, a lower limit or a higher free-space threshold asks first when files would go, and says how many.

::docs-table[vh trash server]{kind="options" from="cli:trash server" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--keep` |  | `time` |  | How long files stay: 90m, 2h, 7d or off. |
| `--max-size` |  | `size` |  | The most the trash may take of the disk: 5%, 200GB or off. The oldest files go first, and a larger file isn't kept. |
| `--low-space` |  | `size` |  | Empty the trash early while less of the disk is free than this: 10% or 50GB. |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |
