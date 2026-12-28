---
title: vh peer
navTitle: peer
description: Reference for vh peer - link this server with other Vaulthalla servers, approve link requests and set a linked server's default vault role.
order: 125
status: published
tags:
  - cli
  - reference
---

# vh peer

`vh peer` links this server with other Vaulthalla servers, the first step before [mirroring](/cli/mirror) a vault
between them. A linked server is its own kind of principal: it never acts as a user. Linking is a pairing like a
device's: one server opens a 10-minute window (`vh peer pair`), the other asks to link (`vh peer link <address>`), and
a super admin on the first picks the code the second shows.

```bash
vh peer pair                                   # on server A (super admins)
vh peer link a.example.com                     # on server B: shows a code to pick on A
vh peer approve <request> --code <code>        # on A, without the interactive prompt
vh peer list
vh peer policy set <peer> <vault-role>
```

The address is a host, `host:port` or `[v6]:port`; the port defaults to the device listener's, 36972.

Step by step, with what you will see and what to do when linking fails: [Linking Servers](/mirroring/linking-servers).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh peer]{#vh-peer-commands kind="commands" from="cli:peer" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `pair` |  |  | write | Open a 10-minute window for linking another server to this one, and print this server's address, node id and key. |
| `pending` |  | `requests` | read | List the servers waiting in your window to be linked, each with three codes to choose from. |
| `approve` | `<request>` |  | write | Approve a link request with the code the other server shows. |
| `deny` | `<request>` |  | write | Decline a link request. |
| `link` | `<address>` |  | write | Link this server with the one at `<address>` (host, host:port or [v6]:port; the device port 36972 by default), whose super admin has run `vh peer pair`. |
| `list` |  | `ls` | read | List the linked servers and each link's health; --all includes unlinked ones. |
| `info` | `<peer>` | `show` | read | Show one linked server: its key, keys, endpoints and the link's health. |
| `rename` | `<peer> <name>` |  | write | Rename a linked server here (the other server keeps its own name for this one). |
| `introduce` | `<peer> <address>` |  | write | Allow this peer to introduce this server's device address to other price scrapers, or stop. |
| `proxy-mirror` | `<peer>` | `proxy` | write | Hand out a linked server's share links and gifts at this one's public address, or let it hand out this one's (super admins). |
| `publisher-key` |  |  | read | Print this server's loaded public price verification key in PEM format (super admins). |
| `unlink` | `<peer>` |  | destructive | Unlink a server: its key is refused from now on, its connections close, and it is told if it is connected. |
| `policy` |  |  |  | A linked server's default vault role on this server: the role it holds on every vault mirrored with it; a vault's own assignment for it overrides it, implicit_deny meaning no access. |

## `vh peer pair`

::usage[vh peer pair [--close] [--json]]

::docs-table[vh peer pair]{kind="options" from="cli:peer pair" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--close` |  | `flag` |  | Close your window instead. |
| `--json` | `-j` | `flag` |  | Open the window without waiting and print it as JSON. |

## `vh peer pending`

::usage[vh peer pending [--json]]

::docs-table[vh peer pending]{kind="options" from="cli:peer pending" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh peer approve`

::usage[vh peer approve <request> [--code <code>] [--fingerprint <hex>] [--trust <trust>]]

::docs-table[vh peer approve]{kind="options" from="cli:peer approve" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--code` |  | `code` |  | The six-digit code the other server shows. |
| `--fingerprint` |  | `hex` |  | The other server's key (its SPKI SHA-256, 64 hex digits): refuse any other. |
| `--trust` |  | `trust` |  | api for read-only prices, full for normal pairing (default), upgrade for an existing API peer by id. |

## `vh peer deny`

::usage[vh peer deny <request>]

## `vh peer link`

::usage[vh peer link <address> [--fingerprint <hex>] [--trust <trust>] [--json]]

::docs-table[vh peer link]{kind="options" from="cli:peer link" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--fingerprint` |  | `hex` |  | The other server's key (its SPKI SHA-256, 64 hex digits): refuse any other. |
| `--trust` |  | `trust` |  | api for read-only prices, full for normal pairing (default), upgrade for an existing API peer by id. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

For read-only prices, use `vh peer link a.example.com --trust api`. To upgrade peer 3, have the other
operator open a fresh window and run `vh peer link 3 --trust upgrade`. Compare the new code and trust
level on both servers. When approving with `--code`, specify the same `--trust` on the accepting server.

## `vh peer introduce`

::usage[vh peer introduce <peer> <address>]

Run `vh peer introduce 3 a.example.com:36972` to let peer 3 pass this server's address to its other
price scrapers. Stop future announcements with `vh peer introduce 3 off`. See
[Linking Servers](/mirroring/linking-servers) for the consent and verification steps.

## `vh peer proxy-mirror`

::usage[vh peer proxy-mirror <peer> [--serve on|off] [--allow on|off] [--speed <size>|off] [--links] [--stop <link>] [--allow-link <link>]]

Lets a server with a public address hand out the links and gifts of a linked one. Both have to agree: `--allow on` on the server that has
the files, `--serve on` on the one with the public address, in any order. Each asks the other. Without options the command shows how it
is now.

On the server with the public address, `--links` lists what goes through it, and `--stop` ends one of them. On the one with the files,
`--speed` limits how fast it sends. See [Proxy Mirror](/mirroring/proxy-mirror).

::docs-table[vh peer proxy-mirror]{kind="options" from="cli:peer proxy-mirror" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--serve` |  | `on\|off` |  | This server hands out that one's links, at its public addresses ([`sharing.public_urls`](/reference/configuration#sharing-keys)). |
| `--allow` |  | `on\|off` |  | That server may hand out this one's links. |
| `--speed` |  | `size\|off` |  | How fast this server sends through that one, a second and in all, such as `5MB`. |
| `--links` |  | `flag` |  | List the links and gifts of that server which this one hands out, with their ids and what went through. |
| `--stop` |  | `link` |  | End one of those links at this server, with what is being downloaded, until `--allow-link`. |
| `--allow-link` |  | `link` |  | Let it work here again. |

## `vh peer publisher-key`

::usage[vh peer publisher-key]

A super admin can print the local price bot's public verification key for another operator to verify
independently. If the bot has never loaded a key the command fails without creating one.

## `vh peer list`

::usage[vh peer list [--all] [--json]]

::docs-table[vh peer list]{kind="options" from="cli:peer list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--all` | `-a` | `flag` |  | Unlinked servers too. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh peer info`

::usage[vh peer info <peer> [--json]]

::docs-table[vh peer info]{kind="options" from="cli:peer info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh peer rename`

::usage[vh peer rename <peer> <name>]

## `vh peer unlink`

::usage[vh peer unlink <peer>]

## `vh peer policy`

A linked server's default vault role is the role it holds on every vault mirrored with it, unless the vault assigns
it another (`vh vault role assign <vault> <role> --peer <server>`).

::docs-table[vh peer policy]{#vh-peer-policy-commands kind="commands" from="cli:peer policy" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `show` | `<peer>` | `get, info` | read | Show a linked server's default vault role here: the role it holds on every vault mirrored with it, unless the vault assigns it another (`vh vault role assign <vault> <role> --peer <server>`). |
| `set` | `<peer> <role>` |  | write | Set a linked server's default vault role here (a vault role's name or id), or `none`. |
| `account-set` | `<peer> <vault> <account> <created> <role>` |  | write | Approve or revoke an account's vault role on a mirror. Run this command on the vault's core. |

### `vh peer policy show`

::usage[vh peer policy show <peer> [--json]]

::docs-table[vh peer policy show]{kind="options" from="cli:peer policy show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh peer policy set`

::usage[vh peer policy set <peer> <role>]

### `vh peer policy account-set`

::usage[vh peer policy account-set <peer> <vault> <account> <created> <role>]

Use the vault ID on the core and the user ID and creation timestamp on the mirror. Use `none` to revoke access.
