---
title: vh connector
navTitle: connector
description: Reference for vh connector - let hosted AI apps and AI tools on other computers use this server's tools as your account, and revoke them.
order: 133
status: published
tags:
  - cli
  - reference
---

# vh connector

Remote connectors let hosted AI apps (Claude, ChatGPT) and AI tools on other computers use this server's tools as your
account, read-only unless you choose more. They are off by default, and switching them on, setting the policy and
registering clients are for super admins. Whoever runs a connected app holds a key that acts within the access you
granted until it is revoked. The local `vh mcp` server needs none of this: see [vh mcp and vh skill](/cli/agents) and
[AI Agents And MCP](/admin/mcp-and-agents).

```bash
vh connector enable                 # at this server's public https address
vh connector set --max-scope read
vh connector list [--all]
vh connector revoke <grant>
vh connector revoke-all
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh connector]{#vh-connector-commands kind="commands" from="cli:connector" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` |  |  | read | Show the switch, the public address, the policy and how many grants and clients are live (super admins). |
| `enable` |  | `on` | write | Switch remote connectors on at this server's public https address (a host name with a publicly trusted certificate, port 443) (super admins). |
| `disable` |  | `off` | destructive | Switch remote connectors off: every connected app is disconnected now (super admins). |
| `set` |  |  | write | Change what may be granted (super admins): the widest scope (read, write or destructive; write by default), dynamic client registration (off by default), and which hosts may identify clients (any, or a comma-separated list). |
| `list` |  | `ls` | read | List your connected apps (grants), live first; --all lists every user's (super admins). |
| `revoke` | `<grant>` |  | destructive | Disconnect an app now (your own, or anyone's for a super admin): its tokens stop working at once. |
| `revoke-all` |  |  | destructive | Disconnect every app now (super admins), or only one user's with --user (that user, or a super admin). |
| `client` |  | `clients` |  | Clients registered by hand, for apps that can't publish a client-id metadata document (super admins). |

## `vh connector status`

::usage[vh connector status [--json]]

::docs-table[vh connector status]{kind="options" from="cli:connector status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh connector enable`

::usage[vh connector enable --url <origin> [--json]]

::docs-table[vh connector enable]{kind="options" from="cli:connector enable" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--url` | `-u` | `origin` |  | yes | The public origin, https://`<host>`. |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

## `vh connector disable`

::usage[vh connector disable [--json]]

::docs-table[vh connector disable]{kind="options" from="cli:connector disable" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh connector set`

::usage[vh connector set [--max-scope <scope>] [--dcr on|off] [--client-hosts <hosts>] [--json]]

::docs-table[vh connector set]{kind="options" from="cli:connector set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--max-scope` |  | `scope` |  | The widest scope a grant may have. |
| `--dcr` |  | `on\|off` |  | Dynamic client registration: on or off. |
| `--client-hosts` |  | `hosts` |  | any, or host names separated by commas. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh connector list`

::usage[vh connector list [--all] [--json]]

::docs-table[vh connector list]{kind="options" from="cli:connector list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--all` | `-a` | `flag` |  | Every user's grants (super admins only). |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh connector revoke`

::usage[vh connector revoke <grant>]

## `vh connector revoke-all`

::usage[vh connector revoke-all [--user <name>]]

::docs-table[vh connector revoke-all]{kind="options" from="cli:connector revoke-all" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--user` |  | `name` |  | Only this user's grants. |

## `vh connector client`

::docs-table[vh connector client]{#vh-connector-client-commands kind="commands" from="cli:connector client" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the clients this server knows (registered, fetched metadata documents, dynamic ones). |
| `add` |  |  | write | Register a client: a name and its exact redirect URI (https, or http to 127.0.0.1, [::1] or localhost, any port). |
| `remove` | `<client>` | `rm` | destructive | Remove a client: it can't sign in again, and every grant it holds ends now. |

### `vh connector client list`

::usage[vh connector client list [--json]]

::docs-table[vh connector client list]{kind="options" from="cli:connector client list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh connector client add`

::usage[vh connector client add --name <name> --redirect <uri> [--json]]

::docs-table[vh connector client add]{kind="options" from="cli:connector client add" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--name` | `-n` | `name` |  | yes | The client's name (1-64 characters). |
| `--redirect` | `-r` | `uri` |  | yes | The exact redirect URI. |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

### `vh connector client remove`

::usage[vh connector client remove <client>]
