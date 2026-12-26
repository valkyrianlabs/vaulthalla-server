---
title: vh fs
navTitle: fs
description: Reference for vh fs - list, download, upload, create, move, delete and restore archived vault files, and choose what stays on the server's disk, over the control socket, without a mount.
order: 122
status: published
tags:
  - cli
  - reference
---

# vh fs

`vh fs` reads and writes vault files without a mount, through the control socket. It is the command-line file path for
hosts without a mount, which includes every Mac: the macOS server never mounts vaults, and Finder access belongs to
Vaulthalla Desktop. It moves single files; for bulk transfers and sync clients use the S3 gateway.

```bash
vh fs ls <vault> <path> [--owner <user>]
vh fs get <vault> <path> [-o <file>|-] [--owner <user>]
vh fs put <vault> <local-file|-> <path> [--overwrite] [--owner <user>]
vh fs mkdir <vault> <path> [--owner <user>]
vh fs mv <vault> <from> <to> [--owner <user>]
vh fs rm <vault> <path> [--recursive] [--owner <user>]
vh fs restore <vault> <path> [--days <n>] [--tier standard|bulk] [--yes] [--owner <user>]
vh fs tier set <vault> <path> <tier> [--owner <user>]
vh fs tier clear|show <vault> <path> [--owner <user>]
vh fs tier apply <vault> <path> [--yes] [--owner <user>]
vh fs keep set <vault> <path> [--off] [--yes] [--owner <user>]
vh fs keep clear|show <vault> <path> [--owner <user>]
vh fs store <vault> [<path> [disk|cloud]] [--archived-ok] [--yes] [--owner <user>]
vh fs free <vault> <path> [--archived-ok --confirm <vault>] [--yes] [--owner <user>]
```

`vh` itself reads the local file (or standard input) for `put` and writes the local file for `get`; the daemon only
ever sees the vault path. Permissions are the web console's: `ls` needs List, `get` needs Read, `put` needs Write on
the new path (missing folders are created) and `--overwrite` needs Overwrite on the existing file. Something you
can't see is answered as if it weren't there: "no such file or directory" when you may list the nearest folder above it
that you can see, "permission denied" otherwise, the same as for a path that doesn't exist. Removing someone's access stops their running transfer.
`vh fs get` and `vh fs put` are never available to agents.

::docs-table[vh fs exit codes]{kind="exit-codes"}
| Code | Meaning |
| --- | --- |
| `0` | Done. |
| `1` | `rm`: a folder that isn't empty, without `--recursive`. `restore`, `tier apply`, `keep set`, `store`: a request failed or was refused. `keep set`, `store`: it doesn't fit. `free`: it stopped early, or the file has to stay. |
| `64` | Invalid arguments. |
| `65` | A damaged or incomplete transfer. |
| `66` | No such file (local or, where you can read, in the vault). |
| `69` | The vault is read-only here (a copy of another server's vault). |
| `73` | The vault path exists (no `--overwrite`; for `mkdir` and `mv`, the path or destination), or the local output can't be written. |
| `74` | Reading or writing a local file failed. |
| `75` | Too many transfers in progress. |
| `77` | Permission denied. |

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh fs]{#vh-fs-commands kind="commands" from="cli:fs" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `ls` | `<vault> <path>` | `list` | read | List a directory in a vault (or show one file). |
| `get` | `<vault> <path>` | `download` | read | Download a file from a vault. |
| `put` | `<vault> <local> <path>` | `upload` | write | Upload a local file into a vault, encrypted like a web upload. |
| `mkdir` | `<vault> <path>` |  | write | Create a folder in a vault. |
| `mv` | `<vault> <from> <to>` | `move, rename` | write | Move or rename a file, link or folder in a vault. |
| `rm` | `<vault> <path>` | `remove, delete` | destructive | Delete a file, link or folder in a vault, as the web console does: files go to the vault's trash (`vh trash` brings them back), folders and links are removed. |
| `restore` | `<vault> <path>` |  | write | Make archived files readable again: report what is archived at the path, and request its restore with `--yes`. |
| `tier` |  |  |  | Storage tiers by directory: keep part of an S3 vault in another storage class than the rest. |
| `keep` |  |  |  | Choose what of an S3 vault always stays on this server's disk. |
| `store` | `<vault> <path> <where>` |  | destructive | Choose how a file or folder at the top of a hybrid vault is stored: on disk or in the cloud. |
| `free` | `<vault> <path>` |  | destructive | Delete the copies of a file, or of a folder's files, from this server's disk once it is proven that the vault's buckets can give them back. |

## `vh fs ls`

::usage[vh fs ls <vault> <path> [--owner id|name]]

::docs-table[vh fs ls]{kind="options" from="cli:fs ls" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh fs get`

::usage[vh fs get <vault> <path> [--owner id|name] [--output <file>]]

`get -o <file>` writes to a temporary file next to `<file>` and replaces `<file>` only when every byte arrived and the
stored file passed its integrity check; anything else leaves `<file>` as it was. Without `-o`, the bytes go to standard
output, and `vh` refuses to write them to a terminal unless you pass `-o -`.

::docs-table[vh fs get]{kind="options" from="cli:fs get" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--output` | `-o` | `file` |  | Write to this local file (written by vh, atomically, only if the whole file arrived intact); - for stdout. |

## `vh fs put`

::usage[vh fs put <vault> <local> <path> [--owner id|name] [--overwrite]]

A `put` stores nothing unless the whole file arrives, and a replacement fails if the file changed while uploading.

It takes files up to [`transfer.max_file_bytes`](/reference/configuration#resumable-uploads), by default as large as the
vault format holds (just under 64 GiB). While a file is being stored, the server's data disk needs room for it twice.

::docs-table[vh fs put]{kind="options" from="cli:fs put" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--overwrite` |  | `flag` |  | Replace the file if it exists (needs the Overwrite permission on it). |

## `vh fs mkdir`

::usage[vh fs mkdir <vault> <path> [--owner id|name]]

`mkdir`, `mv` and `rm` do what the web console's folder, move, rename and delete actions do, with the same permissions
(Touch for a new folder; Rename within a folder, Move into another; Delete) and the same audit events. `mkdir` creates
one folder in an existing one. A folder's path overrides count for everything in it: `rm` of a folder needs Delete on
everything it holds, and `mv` needs Move or Rename on everything it holds, or nothing changes. `mv` also refuses a move
or rename that would let you list or read something at its new path that you may not list or read where it is now,
and a rename within a folder needs Rename at the new name of everything it holds too.

::docs-table[vh fs mkdir]{kind="options" from="cli:fs mkdir" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh fs mv`

::usage[vh fs mv <vault> <from> <to> [--owner id|name]]

`mv` never replaces an entry at its destination.

::docs-table[vh fs mv]{kind="options" from="cli:fs mv" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh fs rm`

::usage[vh fs rm <vault> <path> [--owner id|name] [--recursive] [--yes]]

`rm` moves a file to the vault's trash, from where [`vh trash restore`](/cli/trash) brings it back until its time is
over (24 hours unless changed). A folder is removed with its files going to the trash, and one that isn't empty needs
`--recursive`. When files can't be brought back, because the vault has no trash or they are
[too large for it](/vaults/trash#how-much-space-it-takes), `rm` asks first in a terminal. A script is not asked; the
output says what was deleted for good.

::docs-table[vh fs rm]{kind="options" from="cli:fs rm" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--recursive` | `-r` | `flag` |  | Remove a folder that isn't empty, with everything in it. |
| `--yes` |  | `flag` |  | Don't ask. |

## `vh fs restore`

::usage[vh fs restore <vault> <path> [--owner id|name] [--remote <remote>] [--days <n>] [--tier standard|bulk] [--yes]]

Asks the provider to make archived files readable again: files whose only copy is in the bucket in an archive storage
class (AWS `GLACIER` or `DEEP_ARCHIVE`). Without `--yes` nothing is requested; the command shows how many files at the
path are archived, their size, how long the provider takes and how earlier requests are doing. The provider bills the
requests, the retrieval and the temporary copy, and Vaulthalla has no prices for them.

One run requests up to 1,000 files; run it again for the rest. A file that is already being restored isn't requested
twice. It needs Read on each file (files you can't read are left out) and, with `--yes`, the vault's sync trigger
permission; the bucket's credential needs `s3:RestoreObject`. See
[Archive tiers](/vaults/s3-r2-vaults#archive-tiers).

On a vault with [several buckets](/vaults/s3-r2-vaults#several-buckets-for-one-vault) a file that another bucket still has
in readable form needs no restore: the command counts it and requests nothing for it, unless you name the bucket to
restore in with `--remote`.

::docs-table[vh fs restore]{kind="options" from="cli:fs restore" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--days` |  | `n` |  | How many days the readable copy stays, 1 to 365 (default: 7). |
| `--tier` |  | `standard\|bulk` |  | Retrieval speed: standard (default) or bulk (slower and cheaper). |
| `--yes` |  | `flag` |  | Request the restore; without it the command only reports. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

## `vh fs tier`

::docs-table[vh fs tier]{#vh-fs-tier-commands kind="commands" from="cli:fs tier" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set` | `<vault> <path> <tier>` |  | write | Store new files under a directory in this storage tier, and print what the tier costs. |
| `clear` | `<vault> <path>` |  | write | Remove a directory's own storage tier: new files under it take the tier of the next directory up that has one, else the vault's. |
| `show` | `<vault> <path>` |  | read | Show the storage tier new content at a path gets and where it is set (the directory itself, a directory above it, or the vault). |
| `apply` | `<vault> <path>` |  | write | Rewrite the files already stored under a path to the storage tier each has now, with one copy inside the bucket per file. |

What a directory's tier does, and what moving a file or attaching another bucket means for it, is in
[Storage tiers by directory](/vaults/s3-r2-vaults#storage-tiers-by-directory). A directory's tier belongs to one bucket.
On a vault with several, `--remote` names it; it can be left out when only one of the providers has storage tiers, as with
AWS and Backblaze B2.

### `vh fs tier set`

::usage[vh fs tier set <vault> <path> <tier> [--owner id|name] [--remote <remote>]]

Only a tier the vault's provider offers is accepted; the command prints its conditions, such as the minimum billing
period. The path must be a directory; `/` stands for the whole vault. Needs the permission to edit the vault, like the
vault's own tier.

::docs-table[vh fs tier set]{kind="options" from="cli:fs tier set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh fs tier clear`

::usage[vh fs tier clear <vault> <path> [--owner id|name] [--remote <remote>]]

::docs-table[vh fs tier clear]{kind="options" from="cli:fs tier clear" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh fs tier show`

::usage[vh fs tier show <vault> <path> [--owner id|name] [--remote <remote>]]

For a directory it also lists those below with a tier of their own. For a file it shows the storage class its object has
now, and says when that isn't the one its tier asks for. It reads this server's records and sends no request.

::docs-table[vh fs tier show]{kind="options" from="cli:fs tier show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh fs tier apply`

::usage[vh fs tier apply <vault> <path> [--owner id|name] [--remote <remote>] [--yes]]

Without `--yes` nothing is rewritten: the command shows how many files and bytes would be, and which of them are in a
storage class with a minimum billing period, which the provider charges for in full when a file is replaced early. With
`--yes` it needs the vault's sync trigger permission too, and sends one HEAD and one copy request for each file, within
the vault's [request budgets](/cost-control/request-budgets) and [price budgets](/cost-control/price-budgets). The files
aren't downloaded.

One run rewrites up to 1,000 files, or as many as it gets to in five minutes, while the vault's sync waits. Run it again
for the rest: a file that is done isn't copied twice, also after a run that was stopped. Skipped and counted are archived
files ([restore](#vh-fs-restore) them first) and files over 5 GiB, which the provider can't copy in one request.

::docs-table[vh fs tier apply]{kind="options" from="cli:fs tier apply" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--yes` |  | `flag` |  | Rewrite the objects; without it the command only reports. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

## `vh fs keep`

::docs-table[vh fs keep]{#vh-fs-keep-commands kind="commands" from="cli:fs keep" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set` | `<vault> <path>` |  | write | Keep a file, or everything in a folder, on this server's disk, whatever the vault's local limit says. |
| `clear` | `<vault> <path>` |  | write | Remove a file's or folder's own setting: the next one above it holds again, and without one its files may be freed. |
| `show` | `<vault> <path>` |  | read | Show whether a path is kept on this server's disk, by which setting, and how much of it is there now; in a hybrid vault, how it is stored. |

These choose what of a `cache` vault always stays on **this server's** disk. In a hybrid vault,
[`vh fs store`](#vh-fs-store) does that. What Vaulthalla Desktop keeps downloaded on a Mac
is set in Finder and has nothing to do with it. How keeping, freeing and the limit work together is in
[What stays on this server's disk](/vaults/s3-r2-vaults#what-stays-on-this-servers-disk).

### `vh fs keep set`

::usage[vh fs keep set <vault> <path> [--owner id|name] [--yes] [--off]]

The nearest setting at or above a file holds, so one folder inside a kept folder can be let go with `--off`. When everything
at the path is on the disk already, the setting is made at once. When files have to be downloaded first, the command shows
how many, from which bucket, what that costs and how much room there is, and changes nothing until you add `--yes`. It is
refused with the numbers when they don't fit. Archived files are listed; `vh fs restore` makes them readable first.

Needs the permission to edit the vault, and the vault's sync trigger permission to download.

::docs-table[vh fs keep set]{kind="options" from="cli:fs keep set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--yes` |  | `flag` |  | Set it and download what isn't on this server's disk yet; without it a command that would have to download only reports. |
| `--off` |  | `flag` |  | Don't keep it: its files may be freed though a folder above it is kept. |

### `vh fs keep clear`

::usage[vh fs keep clear <vault> <path> [--owner id|name]]

::docs-table[vh fs keep clear]{kind="options" from="cli:fs keep clear" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |

### `vh fs keep show`

::usage[vh fs keep show <vault> <path> [--owner id|name]]

For a folder it also lists the settings below it. For a file it shows what each of the vault's buckets has of it. It reads
this server's records and sends no request.

::docs-table[vh fs keep show]{kind="options" from="cli:fs keep show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh fs store`

::usage[vh fs store <vault> <path> <where> [--owner id|name] [--yes] [--archived-ok]]

Chooses how a file or folder at the top of a [hybrid vault](/vaults/s3-r2-vaults#hybrid-vaults) is stored. Everything in a folder
is stored as the folder is.

- `vh fs store <vault>` lists everything at the top: how it is stored, and how much of it is on this server now.
- `vh fs store <vault> <path>` shows one file or folder, and why files that are to leave are still here.
- `vh fs store <vault> <path> cloud` shows what storing it in the cloud means: how much leaves this server, where the only copies
  will be, and what reading them back costs. With `--yes` it does it. If the bucket archives the files, it asks for
  `--archived-ok`. The command deletes nothing itself: files leave once every bucket is proven to have them.
- `vh fs store <vault> <path> disk` downloads what isn't here, after showing the size, the price and the room there is. With
  `--yes` it does it, for up to five minutes per run; run it again for the rest.
- With the path `/` it sets how files and folders that are added at the top later are stored. What is there stays as it is.

Needs the permission to edit the vault, and the vault's sync trigger permission to download. For [agents](/cli/agents) it counts
as destructive, like `vh fs free`.

::docs-table[vh fs store]{kind="options" from="cli:fs store" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--yes` |  | `flag` |  | Set it; without it a command that would remove files from this server or download any only reports. |
| `--archived-ok` |  | `flag` |  | Store it in the cloud though the bucket archives it, so that opening a file takes a paid restore that lasts hours. |

## `vh fs free`

::usage[vh fs free <vault> <path> [--owner id|name] [--confirm vault] [--yes] [--archived-ok]]

Deletes the copies of a file, or of a folder's files, from this server's disk. The files stay in the vault: they are listed
as before, and opening one downloads it again. Without `--yes` nothing is deleted: the command shows how much would go, what
stays and why.

With `--yes` every bucket is asked about each file right before its copy goes. A copy stays whenever that doesn't prove that
the file can be read back, so less may go than the report said. One run takes up to five minutes; run it again for the rest.

::docs-table[vh fs free]{kind="options" from="cli:fs free" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--confirm` |  | `vault` |  | The vault's name, to confirm --archived-ok. |
| `--yes` |  | `flag` |  | Free the files; without it the command only reports. |
| `--archived-ok` |  | `flag` |  | Also free files whose other copies are all archived: opening one then needs a paid restore that takes hours. With --yes it also needs --confirm. |
