---
title: Command Reference
description: Every vh command namespace, with links to the per-namespace reference pages, and the global commands help, version and status.
order: 110
status: published
tags:
  - cli
  - reference
---

# Command Reference

The command reference has one page per `vh` namespace. Each page lists every command of the namespace with its
arguments, aliases and effect, and every option with its type and default, as the installed version's usage registry
defines them; `vh help <namespace>` on the host prints the same help text. How the CLI connects to the daemon, its exit
codes and its security notes are in the [CLI Guide](/cli).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Namespaces

The **Effect** column says whether a command only reads (`read`), changes something (`write`) or deletes or replaces
data (`destructive`); agents and paired devices are limited by it. A namespace has no effect of its own.

::docs-table[vh]{#vh-namespaces kind="commands" from="cli:" omit="cloud"}
| Command | Aliases | Effect | Summary |
| --- | --- | --- | --- |
| `setup` |  |  | [vh setup](/cli/setup): Perform explicit Vaulthalla integration setup tasks. |
| `teardown` |  |  | [vh teardown](/cli/setup): Perform explicit Vaulthalla integration teardown tasks. |
| `user` | `u` |  | [vh user](/cli/user): Manage users and their multi-factor sign-in. |
| `group` | `g` |  | [vh group](/cli/group): Manage groups and their members. |
| `role` | `roles, r` |  | [vh role](/cli/role): Manage admin and vault roles. |
| `permission` | `perm` | read | [vh permission](/cli/role#permission-flags): Display available permission flags for user and vault roles. |
| `api-key` | `aku, ak` |  | [vh api-key](/cli/api-key): Manage the provider credentials S3, R2 and B2 vaults use. |
| `aws` |  |  | [vh aws](/cli/aws): Sign in to AWS with IAM Roles Anywhere: temporary credentials instead of long-lived access keys. |
| `upstream` |  |  | [vh upstream](/cli/upstream): Administer upstream AWS S3, Cloudflare R2 and Backblaze B2 accounts: bucket inventory, protection locks, lifecycle, adoption checks, cleanup and event-driven sync. |
| `vault` | `v` |  | [vh vault](/cli/vault): Manage vaults: roles, keys, sync, recovery settings, remotes, format and read grants. |
| `sync` |  |  | [vh sync](/cli/sync): Resolve sync conflicts. |
| `resolve` |  | destructive | [vh resolve](/cli/sync#vh-resolve): Shortcut for `vh sync resolve`. |
| `fs` | `files` |  | [vh fs](/cli/fs): Read and write vault files without a mount, over the control socket. |
| `share` |  |  | [vh share](/cli/share): Links to files and folders, for people without an account: make them, see them, let them open at another address, and end them. |
| `trash` |  |  | [vh trash](/cli/trash): Deleted and replaced files, which wait in their vault's trash for a while: see them, bring them back, delete them for good, and set how long they wait. |
| `recovery` |  |  | [vh recovery](/cli/recovery): Find and restore earlier versions of files: local snapshots, local versions and provider (S3) object versions. |
| `snapshot` | `snapshots` |  | [vh snapshot](/cli/recovery#snapshots): Explicit, named local recovery points of files and directory trees. |
| `device` |  |  | [vh device](/cli/device): Pair and manage devices (Vaulthalla Desktop). |
| `peer` |  |  | [vh peer](/cli/peer): Link this server with other Vaulthalla servers. |
| `mirror` |  |  | [vh mirror](/cli/mirror): Mirror a vault between this server and a linked one. |
| `audit` |  |  | [vh audit](/cli/audit): The tamper-evident audit trail: who did what, hash-chained and signed. |
| `diag` |  |  | [vh diag](/cli/diag): Find out what is wrong: the findings with their likely causes, single runs and operations, what happened around a time, the log and the changed settings. |
| `health` |  |  | [vh health](/cli/health): Health findings: what the server reports as wrong, and what was said about it. |
| `secrets` | `secret` |  | [vh secrets](/cli/secrets): Manage internal secrets and rotate the masters that protect keys. |
| `s3-gateway` | `s3gw` |  | [vh s3-gateway](/cli/s3-gateway): Manage the Vaulthalla S3-compatible gateway. |
| `pricing` | `price` |  | [vh pricing](/cli/pricing): Manage S3 price budget policies. |
| `email` |  |  | [vh email](/cli/email): Manage operator email configuration and diagnostics. |
| `connector` |  |  | [vh connector](/cli/connector): Let hosted AI apps and AI tools on other computers use this server's tools as your account. |
| `mcp` |  | read | [vh mcp](/cli/agents): Run a Model Context Protocol server on standard input/output for an AI agent. |
| `skill` | `skills` |  | [vh skill](/cli/agents#vh-skill): Install the Vaulthalla skill for an AI agent. |
| `status` |  | read | Show a concise runtime status snapshot, including a live database round trip. |
| `help` | `-h, --h, --help` | read | Show help about a command or namespace. |
| `version` | `-v, --v, --version` | read | Show version information about Vaulthalla. |

`vh cloud`, which links a server to a Vaulthalla Cloud account, is not documented here: Vaulthalla Cloud is not yet
available.

## Global Commands

```bash
vh
vh help vault sync
vh vault sync --help
vh version
vh status
```

Running a namespace without a subcommand prints its help, and `--help` after any command prints that command's.

`vh status` prints the runtime state with a live database round trip, including the configured filesystem mount mode
beside its actual state. Its exit status is `0` when healthy, `1` degraded and `2` critical (for example, the database
is unreachable), plus the connection codes every command shares: see [Exit Codes](/cli#exit-codes).
