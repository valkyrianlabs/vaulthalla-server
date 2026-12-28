---
title: vh share
navTitle: share
description: Reference for vh share - make links to files and folders, see them, let them open at another address and end them.
order: 131
status: published
tags:
  - cli
  - reference
---

# vh share

`vh share` makes and manages links to files and folders for people without an account, as **Share link…** in the web console does.
What the kinds of link mean, and who can open them: [Sharing](/sharing). [Gifts](/sharing/gifts) are made in the web console.

```bash
vh share create photos /trip.zip                 # prints the link, this once
vh share create photos /trip --type browse --expires 7d
vh share list
vh share end 3f2a81c4
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh share]{#vh-share-commands kind="commands" from="cli:share" keep="servers:args,list:args" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `servers` | `[vault]` | `places` | read | Where links can open: at this server's public addresses, or at those of a linked server that hands out this one's links ([Proxy Mirror](/mirroring/proxy-mirror)), and why one can't be used right now. |
| `create` | `<vault> <path>` | `new` | write | Make a link to a file or a folder and print its address, which is shown this once. |
| `list` | `[vault]` | `ls` | read | The links you made, or with a vault all links to its files that you may manage: what each gives, where it opens, and when it stops working. |
| `move` | `<link>` |  | write | Let a link open at another address. |
| `end` | `<link>` | `revoke` | destructive | End a link: it stops working at once, running downloads included, and can't be brought back. |

`<link>` is a link's id, as `vh share list` prints it. Its first 8 characters are enough. AI agents can't use any of these commands.

## `vh share servers`

::usage[vh share servers [vault] [--owner id|name] [--json]]

With a vault, whether you may share its files through a linked server counts too.

::docs-table[vh share servers]{kind="options" from="cli:share servers" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh share create`

::usage[vh share create <vault> <path> [--through <server>] [--type <type>] [--expires <time>] [--email <addresses>] [--name <text>] [--max-downloads <number>] [--owner id|name] [--json]]

Without `--through`, the link opens at this server's first public address. If it has none, the command prints the link's path, which you
put behind the address people use for this server.

::docs-table[vh share create]{kind="options" from="cli:share create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--through` |  | `server` | `here` | Where it opens: `here`, a linked server's name, or one public address of either (`vh share servers` lists them). |
| `--type` |  | `type` | `download` | `download`: only the download, a folder as one ZIP file. `browse`: a page to look through it. `upload`: people put files into the folder. |
| `--expires` |  | `time` | `30d` | When it stops working: `12h`, `7d` or `never`. |
| `--email` |  | `addresses` |  | Only for these people, separated by commas. They confirm their address with a code, which needs [operator email](/admin/operator-emails). |
| `--name` |  | `text` |  | What people see it called, instead of the file's name. |
| `--max-downloads` |  | `number` |  | How often it can be downloaded. |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh share list`

::usage[vh share list [vault] [--all] [--owner id|name] [--json]]

The addresses of links aren't in the list: they are only known when a link is made.

::docs-table[vh share list]{kind="options" from="cli:share list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--all` |  | `flag` |  | Links that have ended as well. |
| `--owner` | `-o` | `id\|name` |  | The vault owner; needed when a vault name isn't unique. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh share move`

::usage[vh share move <link> --through <server> [--yes] [--json]]

The link gets a new address, which is printed, and the one you sent stops working. Asks first.

::docs-table[vh share move]{kind="options" from="cli:share move" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--through` |  | `server` |  | Required. `here`, a linked server's name, or one public address of either. |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh share end`

::usage[vh share end <link> [--yes]]

The files stay. Asks first.

::docs-table[vh share end]{kind="options" from="cli:share end" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask (for scripts). |
