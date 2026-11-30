---
title: vh user
navTitle: user
description: Reference for vh user - create, inspect, update and delete application users, and manage their multi-factor sign-in.
order: 112
status: published
tags:
  - cli
  - reference
---

# vh user

`vh user` manages application users: the accounts people sign in to the web console with, and that Linux users are
bound to (`--linux-uid`; the option has that name on macOS too) so their `vh` commands act as them. Aliases include
`vh users` and `vh u`.

```bash
vh user create <username> --role <role-or-id> [--email <email>] [--linux-uid <uid>]
vh user info <username-or-id>
vh user update <username-or-id> --name <new-name> --email <email> --role <role-or-id> --linux-uid <uid>
vh user delete <username-or-id>
```

The built-in `super_admin` role and user are protected from normal create, update, and delete operations. See
[Users, Groups And Roles](/admin/users-groups-roles).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh user]{#vh-user-commands kind="commands" from="cli:user" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all users in the system. |
| `create` | `<username>` | `new, add, mk` | write | Create a new user. |
| `delete` | `<username>` | `remove, rm` | destructive | Delete an existing user by username. |
| `info` | `<username>` | `show, get` | read | Get information about a specific user by username. |
| `update` | `<username>` | `set, modify, edit` | write | Update properties of an existing user. |
| `mfa` |  |  |  | Multi-factor sign-in of a user: status, require, and reset (host recovery). |

## `vh user list`

::usage[vh user list [--limit <limit>] [--page <page>] [--sort <field>] [--direction asc|desc] [--filter <text>]]

::docs-table[vh user list]{kind="options" from="cli:user list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |

## `vh user create`

::usage[vh user create <username> --role name|id [--email <email>] [--linux-uid <id>]]

::docs-table[vh user create]{kind="options" from="cli:user create" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--role` | `-r` | `name\|id` |  | yes | Role name or ID to assign to the user. |
| `--email` | `-e` | `email` |  | no | Email address of the user. |
| `--linux-uid` | `--uid` | `id` |  | no | Linux UID for system integration. |

## `vh user delete`

::usage[vh user delete <username> [--transfer-to <user>] [--yes]]

::docs-table[vh user delete]{kind="options" from="cli:user delete" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--transfer-to` |  | `user` |  | Give the user's vaults to this user instead of destroying them. |
| `--yes` |  | `flag` |  | Delete without asking for confirmation. |

## `vh user info`

::usage[vh user info <username>]

## `vh user update`

::usage[vh user update <username> [options]]

::docs-table[vh user update]{kind="options" from="cli:user update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--name` |  | `new_name` |  | New username for the user. |
| `--email` | `-e` | `email` |  | Email address of the user. |
| `--role` | `-r` | `name\|id` |  | Role name or ID to assign to the user. |
| `--linux-uid` | `--uid` | `id` |  | Linux UID for system integration. |
| `--disable` | `--deactivate` | `flag` |  | Deactivate the account and end its sessions. |
| `--enable` | `--activate` | `flag` |  | Reactivate a deactivated account. |

## `vh user mfa`

```bash
vh user mfa status <username-or-id> [--json]
vh user mfa reset <username-or-id> [--reason <text>] [--yes]
vh user mfa require <username-or-id> [--off]
```

Run these as the Linux user bound to your own account (for yourself) or to an account that may reset the target's
password; never with `sudo` (root is refused). A super admin's MFA only a super admin may reset.

::docs-table[vh user mfa]{#vh-user-mfa-commands kind="commands" from="cli:user mfa" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` | `<username>` | `info, show` | read | Whether the user must have MFA and why, their factors (no secrets), recovery codes left, and the recovery cooldown. |
| `reset` | `<username>` |  | destructive | Reset the MFA of a user who lost every factor: their passkeys and authenticator apps are disabled, recovery codes voided, every session signed out and the key-backup grants of their paired devices revoked (the devices stay paired). |
| `require` | `<username>` |  | write | Require MFA for one user whatever the policy level (--off: stop requiring it; the policy may still). |

### `vh user mfa status`

::usage[vh user mfa status <username> [--json]]

::docs-table[vh user mfa status]{kind="options" from="cli:user mfa status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` |  | `flag` |  | Print it as JSON. |

### `vh user mfa reset`

::usage[vh user mfa reset <username> [--reason <text>] [--yes]]

The host recovery for an account that lost every second factor, including the sole super admin: its passkeys and
authenticator apps are disabled, its recovery codes voided, every session signed out and the key-backup grants of its
paired devices revoked (they stay paired). It sets up a new factor at its next sign-in, and sensitive actions wait for
the recovery cooldown. See [Multi-Factor Sign-In](/admin/mfa).

::docs-table[vh user mfa reset]{kind="options" from="cli:user mfa reset" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--reason` |  | `text` |  | Why (kept in the audit trail; default: host recovery). |
| `--yes` |  | `flag` |  | Reset without asking for confirmation. |

### `vh user mfa require`

::usage[vh user mfa require <username> [--off]]

`vh user mfa require` can't change your own account.

::docs-table[vh user mfa require]{kind="options" from="cli:user mfa require" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--off` |  | `flag` |  | Stop requiring MFA for this user. |
