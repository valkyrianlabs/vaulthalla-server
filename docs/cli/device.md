---
title: vh device
navTitle: device
description: Reference for vh device - pair, approve, rename, scope and revoke Vaulthalla Desktop devices, and open the device listener to other hosts.
order: 124
status: published
tags:
  - cli
  - reference
---

# vh device

`vh device` pairs Vaulthalla Desktop with your account. A paired device acts as your account, with your permissions,
narrowed by its scope. `--all` and `remote` are for super admins. See [Paired Devices](/admin/devices) and
[Direct Device Connections](/admin/direct-connections).

```bash
vh device pair                                   # open a 10-minute pairing window and approve by number matching
vh device pair --json                            # only open it; print its expiry, device port, node id and server key
vh device pending
vh device approve 7f3a9c1d2e4b6a80 --code 482913
vh device list [--all] [--json]
vh device rename 3 "Studio Mac"
vh device scope 3 read
vh device revoke 3
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh device]{#vh-device-commands kind="commands" from="cli:device" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `pair` |  |  | write | Open a 10-minute pairing window for your account. |
| `pending` |  | `requests` | read | List the devices waiting in your pairing window, each with three codes to choose from. |
| `approve` | `<request>` |  | write | Approve a pairing request with the code the device shows. |
| `deny` | `<request>` |  | write | Deny a pairing request; the device is told it was declined. |
| `list` |  | `ls` | read | List your paired devices (revoked ones included); --all lists every user's (super admins). |
| `rename` | `<device> <name>` |  | write | Rename a device. |
| `revoke` | `<device>` | `unpair` | destructive | Unpair a device. |
| `scope` | `<device> <scope>` |  | write | Change what a device may do: read, write or destructive (full: no limit beyond your account's own). |
| `scopes` |  |  | read | What each device scope allows, from the contract the daemon enforces: the ws commands, the MCP tools and vh commands an agent on the device may run, and the HTTP lanes. |
| `remote` |  |  |  | Whether devices on other hosts may connect (super admins). |

## `vh device pair`

::usage[vh device pair [--close] [--any] [--json]]

::docs-table[vh device pair]{kind="options" from="cli:device pair" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--close` |  | `flag` |  | Close your pairing window instead. |
| `--any` |  | `flag` |  | With --close: close whoever's window is open (super admins). |
| `--json` | `-j` | `flag` |  | Open the window without waiting and print it as JSON. |

## `vh device pending`

::usage[vh device pending [--json]]

::docs-table[vh device pending]{kind="options" from="cli:device pending" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh device approve`

::usage[vh device approve <request> [--code <code>] [--scope <scope>]]

::docs-table[vh device approve]{kind="options" from="cli:device approve" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--code` |  | `code` |  | The six-digit code the device shows (number matching). |
| `--scope` |  | `scope` |  | What the device may do: read, write or destructive (default: what it asked for, else destructive). |

## `vh device deny`

::usage[vh device deny <request>]

## `vh device list`

::usage[vh device list [--all] [--json]]

::docs-table[vh device list]{kind="options" from="cli:device list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--all` | `-a` | `flag` |  | Every user's devices (super admins only). |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh device rename`

::usage[vh device rename <device> <name>]

## `vh device revoke`

::usage[vh device revoke <device>]

## `vh device scope`

::usage[vh device scope <device> <scope>]

## `vh device scopes`

::usage[vh device scopes [--scope <scope>] [--json]]

::docs-table[vh device scopes]{kind="options" from="cli:device scopes" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--scope` |  | `scope` |  | Only this scope: read or write. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh device remote`

The device listener answers on loopback until `remote` is on. `enable` rebinds it to every interface at once and
writes `device_server.remote` in [config.yaml](/reference/configuration#service-endpoints).

::docs-table[vh device remote]{#vh-device-remote-commands kind="commands" from="cli:device remote" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` |  |  | read | Show where the device listener listens and the server key's pin. |
| `enable` |  | `on` | write | Let devices on other hosts connect: the listener rebinds to every interface now and stays that way across restarts and upgrades. |
| `disable` |  | `off` | destructive | Back to loopback only; device sessions from other hosts close. |

### `vh device remote status`

::usage[vh device remote status [--json]]

::docs-table[vh device remote status]{kind="options" from="cli:device remote status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh device remote enable`

::usage[vh device remote enable]

### `vh device remote disable`

::usage[vh device remote disable]
