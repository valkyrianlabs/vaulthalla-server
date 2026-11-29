---
title: vh role and vh permission
navTitle: role, permission
description: Reference for vh role and vh permission - admin roles, vault roles and the permission flags they grant.
order: 114
status: published
tags:
  - cli
  - reference
---

# vh role and vh permission

Two kinds of roles decide what an account may do. **Admin roles** grant server-wide capabilities: user, group, role,
vault, API key, encryption key, audit and admin management. **Vault roles** grant what an account may do inside a
vault: list, create, download, delete, rename, move, share, sync, version, tag, metadata, file lock, access and vault
management. Aliases include `vh roles` and `vh r`.

Permissions are given as `--allow-<permission>` and `--deny-<permission>` flags, named as `vh permission` lists them;
any other option is refused as unknown. `--from` starts a new role from an existing one's permissions.

```bash
vh permission --type user
vh role admin create support-lead --from support --allow-<permission> ...
vh role admin update <role> --allow-stats-view
vh role vault create <name> --allow-<permission> ...
```

Assigning a vault role to a user, group or linked server is `vh vault role assign`; see
[vh vault](/cli/vault#vh-vault-role). See [Users, Groups And Roles](/admin/users-groups-roles).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Roles

::docs-table[vh role]{#vh-role-commands kind="commands" from="cli:role" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `admin` |  | `a` |  | Manage admin roles. |
| `vault` |  | `v` |  | Manage vault roles. |

### `vh role admin`

::docs-table[vh role admin]{#vh-role-admin-commands kind="commands" from="cli:role admin" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all admin roles in the system. |
| `create` | `<role_name>` | `new, add, mk` | write | Create a new admin role with specified permissions. |
| `delete` | `<role>` | `remove, del, rm` | destructive | Delete an existing admin role by ID or name. |
| `info` | `<role>` | `show, get` | read | Display detailed information about a specific admin role. |
| `update` | `<role>` | `set, modify, edit` | write | Update properties and permissions of an existing admin role. |

### `vh role admin list`

::usage[vh role admin list [options]]

::docs-table[vh role admin list]{kind="options" from="cli:role admin list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh role admin create`

::usage[vh role admin create <role_name> [--description <description>] [--from id|name]]

::docs-table[vh role admin create]{kind="options" from="cli:role admin create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--description` | `--desc, -d` | `description` |  | Description of the role. |
| `--from` |  | `id\|name` |  | Inherit permissions from an existing role ID or name. |

### `vh role admin delete`

::usage[vh role admin delete <role>]

### `vh role admin info`

::usage[vh role admin info <role>]

### `vh role admin update`

::usage[vh role admin update <role> [--description <description>] [--name <new_name>]]

::docs-table[vh role admin update]{kind="options" from="cli:role admin update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--description` | `--desc, -d` | `description` |  | Description of the role. |
| `--name` |  | `new_name` |  | New name for the role. |

### `vh role vault`

::docs-table[vh role vault]{#vh-role-vault-commands kind="commands" from="cli:role vault" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all vault roles in the system. |
| `create` | `<role_name>` | `new, add, mk` | write | Create a new vault role with specified permissions. |
| `delete` | `<role>` | `remove, del, rm` | destructive | Delete an existing vault role by ID or name. |
| `info` | `<role>` | `show, get` | read | Display detailed information about a specific vault role. |
| `update` | `<role>` | `set, modify, edit` | write | Update properties and permissions of an existing vault role. |

### `vh role vault list`

::usage[vh role vault list [options]]

::docs-table[vh role vault list]{kind="options" from="cli:role vault list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh role vault create`

::usage[vh role vault create <role_name> [--description <description>] [--from id|name]]

::docs-table[vh role vault create]{kind="options" from="cli:role vault create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--description` | `--desc, -d` | `description` |  | Description of the role. |
| `--from` |  | `id\|name` |  | Inherit permissions from an existing role ID or name. |

### `vh role vault delete`

::usage[vh role vault delete <role>]

### `vh role vault info`

::usage[vh role vault info <role>]

### `vh role vault update`

::usage[vh role vault update <role> [--description <description>] [--name <new_name>]]

::docs-table[vh role vault update]{kind="options" from="cli:role vault update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--description` | `--desc, -d` | `description` |  | Description of the role. |
| `--name` |  | `new_name` |  | New name for the role. |

## Permission Flags

::usage[vh permission [--type user|vault] [--user] [--vault]]

```bash
vh permissions
vh permissions --type user
vh permissions --type vault
```

::docs-table[vh permission]{kind="options" from="cli:permission" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--type` |  | `user\|vault` | `both` | Filter permissions by type. |
| `--user` | `-u` | `flag` |  | Filter permissions for user roles. |
| `--vault` | `-v` | `flag` |  | Filter permissions for vault roles. |
