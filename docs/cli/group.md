---
title: vh group
navTitle: group
description: Reference for vh group - create, update and delete groups and manage their members.
order: 113
status: published
tags:
  - cli
  - reference
---

# vh group

`vh group` manages groups. Use groups when permissions should follow a team rather than an individual user: a vault
role assigned to a group applies to every member. Groups can carry a Linux gid (`--linux-gid`).

```bash
vh group create <name> [--desc <description>] [--linux-gid <gid>]
vh group update <name-or-id> --name <new-name> --desc <description> --linux-gid <gid>
vh group user add <group> <user>
vh group user remove <group> <user>
vh group user list <group>
```

See [Users, Groups And Roles](/admin/users-groups-roles).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh group]{#vh-group-commands kind="commands" from="cli:group" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all groups in the system. |
| `create` | `<group>` | `new, add, mk` | write | Create a new group. |
| `delete` | `<group>` | `remove, del, rm` | destructive | Delete an existing group by name or ID. |
| `info` | `<group>` | `show, get` | read | Display detailed information about a group. |
| `update` | `<group>` | `set, mod, modify` | write | Update properties of an existing group. |
| `user` |  | `u` |  | Add or remove users from a group. |

## `vh group list`

::usage[vh group list [options]]

::docs-table[vh group list]{kind="options" from="cli:group list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh group create`

::usage[vh group create <group> [--desc <description>] [--linux-gid <id>]]

::docs-table[vh group create]{kind="options" from="cli:group create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--desc` | `-d` | `description` |  | Description of the group. |
| `--linux-gid` | `--gid` | `id` |  | Linux GID for system integration. |

## `vh group delete`

::usage[vh group delete <group>]

## `vh group info`

::usage[vh group info <group>]

## `vh group update`

::usage[vh group update <group> [--desc <description>] [--linux-gid <id>] [--name <new_name>]]

::docs-table[vh group update]{kind="options" from="cli:group update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--desc` | `-d` | `description` |  | Description of the group. |
| `--linux-gid` | `--gid` | `id` |  | Linux GID for system integration. |
| `--name` |  | `new_name` |  | New name for the group. |

## `vh group user`

::docs-table[vh group user]{#vh-group-user-commands kind="commands" from="cli:group user" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `add` | `<group> <user>` | `new, mk` | write | Add a user to a specific group. |
| `remove` | `<group> <user>` | `del, rm` | destructive | Remove a user from a specific group. |
| `list` | `<group>` | `ls` | read | List all users in a specific group. |

### `vh group user add`

::usage[vh group user add <group> <user>]

### `vh group user remove`

::usage[vh group user remove <group> <user>]

### `vh group user list`

::usage[vh group user list <group>]
