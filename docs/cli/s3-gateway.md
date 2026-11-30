---
title: vh s3-gateway
navTitle: s3-gateway
description: Reference for vh s3-gateway - enable the S3-compatible gateway and manage its credentials, scopes, per-vault roles, buckets, upstream profiles and budgets.
order: 130
status: published
tags:
  - cli
  - reference
---

# vh s3-gateway

`vh s3-gateway` (alias `vh s3gw`) manages the S3-compatible gateway: whether it runs, the inbound credentials S3
clients sign with, the buckets it exposes, the upstream profiles a `CreateBucket` uses and per-key budgets. See
[S3 Gateway](/s3-gateway) and [Credentials And Scopes](/s3-gateway/credentials-and-scopes).

```bash
vh s3-gateway enable
vh s3-gateway creds create laptop --scope user-access --json
vh s3-gateway creds create backup --scope vault-allowlist --default-role reader --selected-vault archive --json
vh s3-gateway creds role assign backup --vault archive --role contributor
vh s3-gateway bucket create-local archive
vh s3-gateway upstream create vl-b2 --api-key b2-main --no-encrypt --sync-strategy mirror --on-sync-conflict keep_local
vh s3-gateway creds scope backup set --upstream vl-b2
vh s3-gateway budget set-key backup --monthly 5 --mode enforce --currency USD
```

Gateway authorization is RBAC-native. `user_access` inherits the principal user's Vaulthalla RBAC. `vault_allowlist`
uses selected vaults plus a key-level default vault role and optional per-vault exceptions. `global` requires an admin
principal and a key-level default vault role. Boolean credential scope flags and `creds scope allow-vault` remain
compatibility shorthand only.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh s3-gateway]{#vh-s3-gateway-commands kind="commands" from="cli:s3-gateway" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` |  |  | read | Show S3 gateway runtime status. |
| `enable` |  |  | write | Enable the S3 gateway in config and restart its runtime service. |
| `disable` |  |  | write | Disable the S3 gateway in config and restart its runtime service. |
| `creds` |  | `credentials, credential` |  | Manage inbound S3 gateway credentials. |
| `bucket` |  | `buckets` |  | Manage S3 gateway bucket bindings. |
| `upstream` |  | `upstream-profile, upstream-profiles` |  | Manage upstream profiles: what a CreateBucket through the gateway creates. |
| `budget` |  | `budgets` |  | Manage S3 gateway per-key and per-key/vault price budgets. |

## `vh s3-gateway status`

::usage[vh s3-gateway status]

## `vh s3-gateway enable`

::usage[vh s3-gateway enable]

## `vh s3-gateway disable`

::usage[vh s3-gateway disable]

## `vh s3-gateway creds`

::docs-table[vh s3-gateway creds]{#vh-s3-gateway-creds-commands kind="commands" from="cli:s3-gateway creds" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `create` | `<name>` | `new, add` | write | Create an inbound gateway credential (an access key and its secret, printed once) for a user: user-access follows that user's own permissions, vault-allowlist limits it to selected vaults with a default vault role, global needs an admin principal. |
| `list` |  | `ls` | read | List the gateway credentials you may see, with their scope and expiry. |
| `revoke` | `<access_key_or_name>` | `delete, rm` | destructive | Revoke a gateway credential: requests signed with it are refused from now on. |
| `scope` | `<access_key_or_name>` |  |  | View or change S3 gateway credential policy. |
| `role` |  | `roles` |  | Manage per-vault role assignments and overrides for a credential. |

### `vh s3-gateway creds create`

::usage[vh s3-gateway creds create <name> [options]]

::docs-table[vh s3-gateway creds create]{kind="options" from="cli:s3-gateway creds create" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--user` | `-u` | `user` |  | Principal user name or ID. |
| `--scope` |  | `scope` |  | Scope: user-access, global, or vault-allowlist. |
| `--vault` |  | `vault` |  | Vault ID or name allowed by the credential; repeat for multiple vaults. |
| `--expires` |  | `duration` |  | Credential lifetime, such as 30d or 12h. |
| `--description` |  | `text` |  | Credential description. |
| `--default-role` | `--default-vault-role, --role` | `role` |  | Default vault role for vault-allowlist credentials. |
| `--selected-vault` |  | `vault` |  | Vault ID or name the default role applies to. |
| `--list` |  | `flag` |  | Allow List operations for scoped vaults. |
| `--read` |  | `flag` |  | Allow Read operations for scoped vaults. |
| `--write` |  | `flag` |  | Allow Write operations for scoped vaults. |
| `--delete` |  | `flag` |  | Allow Delete operations for scoped vaults. |
| `--admin` |  | `flag` |  | Allow bucket admin operations for scoped vaults. |
| `--enforce-budget-for-local-requests` |  | `flag` |  | Count local/cache hits against gateway key budgets. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway creds list`

::usage[vh s3-gateway creds list [--user <user>] [--json]]

::docs-table[vh s3-gateway creds list]{kind="options" from="cli:s3-gateway creds list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--user` | `-u` | `user` |  | Filter by user name or ID. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway creds revoke`

::usage[vh s3-gateway creds revoke <access_key_or_name> [--user <user>]]

::docs-table[vh s3-gateway creds revoke]{kind="options" from="cli:s3-gateway creds revoke" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--user` | `-u` | `user` |  | User name or ID when revoking by name. |

### `vh s3-gateway creds scope`

::usage[vh s3-gateway creds scope <access_key_or_name>]

The credential comes before the subcommand: `vh s3-gateway creds scope <credential> show|set|allow-vault|revoke-vault`.
`set --upstream <profile>|server-default|local` chooses what a `CreateBucket` with this credential creates, and `show`
reads it back (with `--json`, under `upstream`).

::docs-table[vh s3-gateway creds scope]{#vh-s3-gateway-creds-scope-commands kind="commands" from="cli:s3-gateway creds scope" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `show` |  |  | read | Show a credential's final policy: its scope, principal, vaults, default role and upstream profile. |
| `set` |  |  | write | Change a credential's policy: its scope, principal, lifetime, default vault role, the upstream profile its CreateBucket uses and whether local and cache hits count against its budget. |
| `allow-vault` | `<vault>` |  | write | Compatibility shorthand: add one vault to a credential's allowlist with boolean operation flags, still subject to the principal's permissions. |
| `revoke-vault` | `<vault>` |  | destructive | Remove one vault from a credential's allowlist. |

### `vh s3-gateway creds scope show`

::usage[vh s3-gateway creds scope <access_key_or_name> show [--json]]

::docs-table[vh s3-gateway creds scope show]{kind="options" from="cli:s3-gateway creds scope show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway creds scope set`

::usage[vh s3-gateway creds scope <access_key_or_name> set [options]]

::docs-table[vh s3-gateway creds scope set]{kind="options" from="cli:s3-gateway creds scope set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--scope` |  | `scope` |  | Scope: user-access, global, or vault-allowlist. |
| `--user` | `-u` | `user` |  | Retarget principal user name or ID. |
| `--expires` |  | `duration` |  | Credential lifetime, such as 30d or 12h. |
| `--description` |  | `text` |  | Credential description. |
| `--default-role` | `--default-vault-role, --role` | `role` |  | Default vault role for vault-allowlist credentials. |
| `--selected-vault` |  | `vault` |  | Vault ID or name the default role applies to. |
| `--upstream` |  | `profile` |  | What this credential's CreateBucket creates: an upstream profile's name, 'server-default' (the server's default profile), or 'local' (a local vault). |
| `--reapply` |  | `choice` |  | Whether a profile's changed sync settings also apply to the buckets this credential created: on, off, or inherit (the server's setting). |
| `--allow-upstream` |  | `profile` |  | A profile a request made with this credential may select by sending its name as the region, besides the credential's own; repeat for several. Replaces the list; 'none' clears it. |
| `--enforce-budget-for-local-requests` |  | `flag` |  | Count local/cache hits against gateway key budgets. |
| `--no-enforce-budget-for-local-requests` |  | `flag` |  | Do not count local/cache hits against gateway key budgets. |

### `vh s3-gateway creds scope allow-vault`

::usage[vh s3-gateway creds scope allow-vault <vault> [--list] [--read] [--write] [--delete] [--admin]]

::docs-table[vh s3-gateway creds scope allow-vault]{kind="options" from="cli:s3-gateway creds scope allow-vault" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--list` |  | `flag` |  | Allow List operations. |
| `--read` |  | `flag` |  | Allow Read operations. |
| `--write` |  | `flag` |  | Allow Write operations. |
| `--delete` |  | `flag` |  | Allow Delete operations. |
| `--admin` |  | `flag` |  | Allow bucket admin operations. |

### `vh s3-gateway creds scope revoke-vault`

::usage[vh s3-gateway creds scope revoke-vault <vault>]

### `vh s3-gateway creds role`

::docs-table[vh s3-gateway creds role]{#vh-s3-gateway-creds-role-commands kind="commands" from="cli:s3-gateway creds role" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<credential>` | `ls` | read | List a credential's per-vault role assignments. |
| `assign` | `<credential>` |  | write | Assign a vault role to the credential on one vault. |
| `revoke` | `<credential>` |  | destructive | Remove the credential's role assignment on one vault. |
| `override` |  | `overrides` |  | Manage path overrides on a credential's per-vault role. |

### `vh s3-gateway creds role list`

::usage[vh s3-gateway creds role list <credential> [--json]]

::docs-table[vh s3-gateway creds role list]{kind="options" from="cli:s3-gateway creds role list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway creds role assign`

::usage[vh s3-gateway creds role assign <credential> --vault <vault> --role <role> [--json]]

::docs-table[vh s3-gateway creds role assign]{kind="options" from="cli:s3-gateway creds role assign" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |
| `--role` |  | `role` |  | yes | Vault role name or ID. |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

### `vh s3-gateway creds role revoke`

::usage[vh s3-gateway creds role revoke <credential> --vault <vault>]

::docs-table[vh s3-gateway creds role revoke]{kind="options" from="cli:s3-gateway creds role revoke" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |

### `vh s3-gateway creds role override`

::docs-table[vh s3-gateway creds role override]{#vh-s3-gateway-creds-role-override-commands kind="commands" from="cli:s3-gateway creds role override" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<credential>` | `ls` | read | List path overrides for the credential on one vault. |
| `add` | `<credential>` |  | write | Add a path override (allow or deny one permission under a glob). |
| `remove` | `<credential>` | `rm` | destructive | Remove a path override by ID. |

### `vh s3-gateway creds role override list`

::usage[vh s3-gateway creds role override list <credential> --vault <vault> [--json]]

::docs-table[vh s3-gateway creds role override list]{kind="options" from="cli:s3-gateway creds role override list" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

### `vh s3-gateway creds role override add`

::usage[vh s3-gateway creds role override add <credential> --vault <vault> --permission <permission> --pattern <glob> [--effect <effect>] [--allow] [--deny] [--json]]

::docs-table[vh s3-gateway creds role override add]{kind="options" from="cli:s3-gateway creds role override add" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |
| `--permission` | `--perm` | `permission` |  | yes | Permission (qualified name, short name, or ID). |
| `--pattern` | `--path` | `glob` |  | yes | Glob the override applies to. |
| `--effect` |  | `effect` |  | no | allow or deny. |
| `--allow` | `--allow-effect` | `flag` |  | no | Allow (same as --effect allow). |
| `--deny` | `--deny-effect` | `flag` |  | no | Deny (same as --effect deny). |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

### `vh s3-gateway creds role override remove`

::usage[vh s3-gateway creds role override remove <credential> --vault <vault> [--override-id <override_id>]]

::docs-table[vh s3-gateway creds role override remove]{kind="options" from="cli:s3-gateway creds role override remove" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |
| `--override-id` | `--id` | `override_id` |  | no | Override ID (or pass it as the second positional); --id is an alias. |

## `vh s3-gateway bucket`

::docs-table[vh s3-gateway bucket]{#vh-s3-gateway-bucket-commands kind="commands" from="cli:s3-gateway bucket" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the gateway's bucket bindings. |
| `bind` | `<bucket>` |  | write | Expose an existing vault through the gateway as a bucket of this name. |
| `unbind` | `<bucket>` |  | destructive | Remove a bucket binding. |
| `create-local` | `<bucket>` |  | write | Create a local encrypted vault and bind it as a bucket of this name. |
| `create-remote-cache` | `<bucket>` |  | write | Create an API-exclusive cache bucket backed by an upstream S3 or R2 bucket, encrypted before upload unless --no-encrypt. |
| `backfill` | `<bucket>` |  | write | Fill in the gateway's object metadata for a bucket's existing files, from local files or the remote index (--calculate-etags reads the bodies for MD5 ETags). |

### `vh s3-gateway bucket list`

::usage[vh s3-gateway bucket list [--json]]

::docs-table[vh s3-gateway bucket list]{kind="options" from="cli:s3-gateway bucket list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway bucket bind`

::usage[vh s3-gateway bucket bind <bucket> --vault <vault> [--owner <user>] [--mode <mode>] [--api-exclusive]]

::docs-table[vh s3-gateway bucket bind]{kind="options" from="cli:s3-gateway bucket bind" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name to expose. |
| `--owner` |  | `user` |  | no | Vault owner when --vault is a name. |
| `--mode` |  | `mode` |  | no | Bucket mode: local, remote_cache, or remote_proxy. |
| `--api-exclusive` |  | `flag` |  | no | Mark binding API-exclusive. |

### `vh s3-gateway bucket unbind`

::usage[vh s3-gateway bucket unbind <bucket>]

### `vh s3-gateway bucket create-local`

::usage[vh s3-gateway bucket create-local <bucket> [--owner <user>] [--quota <size>]]

::docs-table[vh s3-gateway bucket create-local]{kind="options" from="cli:s3-gateway bucket create-local" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` |  | `user` |  | Owner name or ID. |
| `--quota` |  | `size` |  | Vault quota size. |

### `vh s3-gateway bucket create-remote-cache`

::usage[vh s3-gateway bucket create-remote-cache <bucket> --api-key <api-key> --upstream-bucket <bucket> [--encrypt] [--no-encrypt] [--accept-overwrite-waiver] [--accept-decryption-waiver]]

::docs-table[vh s3-gateway bucket create-remote-cache]{kind="options" from="cli:s3-gateway bucket create-remote-cache" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--api-key` |  | `api-key` |  | yes | Existing upstream S3/R2 API key name or ID. |
| `--upstream-bucket` |  | `bucket` |  | yes | Upstream S3/R2 bucket name. |
| `--encrypt` |  | `flag` |  | no | Encrypt objects before upstream upload. |
| `--no-encrypt` |  | `flag` |  | no | Do not encrypt objects before upstream upload. |
| `--accept-overwrite-waiver` |  | `flag` |  | no | Accept the encryption waiver when the upstream bucket already holds data. |
| `--accept-decryption-waiver` |  | `flag` |  | no | Accept the waiver for storing upstream data unencrypted over existing data. |

### `vh s3-gateway bucket backfill`

::usage[vh s3-gateway bucket backfill <bucket> [--calculate-etags]]

::docs-table[vh s3-gateway bucket backfill]{kind="options" from="cli:s3-gateway bucket backfill" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--calculate-etags` |  | `flag` |  | Read local object bodies to calculate plaintext MD5 ETags. |

## `vh s3-gateway upstream`

An upstream profile is what a `CreateBucket` through the gateway creates in a provider account. See
[Upstream Profiles](/s3-gateway/buckets#upstream-profiles).

::docs-table[vh s3-gateway upstream]{#vh-s3-gateway-upstream-commands kind="commands" from="cli:s3-gateway upstream" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the upstream profiles and the server's default profile. |
| `show` | `<profile>` | `info` | read | Show one upstream profile and the credentials that use it. |
| `create` | `<name>` | `new, add` | write | Create an upstream profile: the API key (with provider administration) and the S3 vault settings for the buckets a CreateBucket through the gateway creates. |
| `update` | `<profile>` | `set, edit` | write | Change an upstream profile. |
| `delete` | `<profile>` | `remove, rm` | destructive | Delete an upstream profile no credential uses. |

### `vh s3-gateway upstream list`

::usage[vh s3-gateway upstream list [--json]]

::docs-table[vh s3-gateway upstream list]{kind="options" from="cli:s3-gateway upstream list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway upstream show`

::usage[vh s3-gateway upstream show <profile> [--json]]

::docs-table[vh s3-gateway upstream show]{kind="options" from="cli:s3-gateway upstream show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway upstream create`

::usage[vh s3-gateway upstream create <name> --api-key <api-key> [options]]

::docs-table[vh s3-gateway upstream create]{kind="options" from="cli:s3-gateway upstream create" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--api-key` |  | `api-key` |  | yes | Upstream API key name or ID, enabled for provider administration. |
| `--sync-strategy` | `--strategy` | `strategy` |  | no | Sync strategy of the vaults: cache, sync or mirror. |
| `--on-sync-conflict` | `--conflict` | `policy` |  | no | Conflict policy: keep_local, keep_remote, keep_newest or ask. |
| `--bucket-prefix` |  | `prefix` |  | no | Prefix of the upstream bucket's name (the upstream bucket is `<prefix>`<gateway bucket>); empty for none. |
| `--description` |  | `text` |  | no | Profile description. |
| `--versioning` |  | `off\|<N>d\|indefinite` |  | no | What every bucket created through the profile keeps on the provider: off (the default: only the latest version), `<N>`d (old versions for N days) or indefinite. Anything but off is Backblaze B2 only; new buckets only. |
| `--encrypt` |  | `flag` |  | no | Encrypt objects before they are uploaded (the default). |
| `--no-encrypt` |  | `flag` |  | no | Store objects upstream as they are, readable straight from the provider. |
| `--accept-versioning` |  | `flag` |  | no | Accept that the profile's buckets keep (and bill for) old versions. |
| `--json` | `-j` | `flag` |  | no | Output the list in JSON format. |

### `vh s3-gateway upstream update`

::usage[vh s3-gateway upstream update <profile> [options]]

::docs-table[vh s3-gateway upstream update]{kind="options" from="cli:s3-gateway upstream update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--sync-strategy` | `--strategy` | `strategy` |  | Sync strategy of the vaults: cache, sync or mirror. |
| `--on-sync-conflict` | `--conflict` | `policy` |  | Conflict policy: keep_local, keep_remote, keep_newest or ask. |
| `--bucket-prefix` |  | `prefix` |  | Prefix of the upstream bucket's name (the upstream bucket is `<prefix>`<gateway bucket>); empty for none. |
| `--description` |  | `text` |  | Profile description. |
| `--versioning` |  | `off\|<N>d\|indefinite` |  | What every bucket created through the profile keeps on the provider: off (the default: only the latest version), `<N>`d (old versions for N days) or indefinite. Anything but off is Backblaze B2 only; new buckets only. |
| `--api-key` |  | `api-key` |  | Another upstream API key name or ID (new buckets only). |
| `--encrypt` |  | `flag` |  | Encrypt objects before they are uploaded (the default). |
| `--no-encrypt` |  | `flag` |  | Store objects upstream as they are, readable straight from the provider. |
| `--accept-versioning` |  | `flag` |  | Accept that the profile's buckets keep (and bill for) old versions. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway upstream delete`

::usage[vh s3-gateway upstream delete <profile>]

## `vh s3-gateway budget`

::docs-table[vh s3-gateway budget]{#vh-s3-gateway-budget-commands kind="commands" from="cli:s3-gateway budget" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `set-key` | `<access_key_or_name>` |  | write | Set the admin-managed monthly price budget of one gateway credential. |
| `set-key-vault` | `<access_key_or_name>` |  | write | Set the monthly price budget of one gateway credential on one vault. |
| `list` |  | `ls` | read | List gateway price budget policies, for every credential you may see or for one (--key). |
| `disable-key` | `<access_key_or_name>` |  | write | Disable a credential's per-key price budget policy. |
| `disable-key-vault` | `<access_key_or_name>` |  | write | Disable a credential's price budget policy on one vault. |
| `ledger` |  |  | read | List recent gateway budget ledger rows: what requests were charged to which policy. |
| `status` |  |  | read | Show gateway budget policies with their usage and ledger state. |

### `vh s3-gateway budget set-key`

::usage[vh s3-gateway budget set-key <access_key_or_name> --monthly <amount> [--mode <mode>] [--currency <currency>] [--no-require-verified-catalog] [--allow-stale-catalog]]

::docs-table[vh s3-gateway budget set-key]{kind="options" from="cli:s3-gateway budget set-key" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--monthly` |  | `amount` |  | yes | Monthly cost cap. |
| `--mode` |  | `mode` |  | no | Budget mode: report, warn, or enforce. |
| `--currency` |  | `currency` |  | no | Currency code. |
| `--no-require-verified-catalog` |  | `flag` |  | no | Allow unverified provider pricing catalogs. |
| `--allow-stale-catalog` |  | `flag` |  | no | Allow stale provider pricing catalogs. |

### `vh s3-gateway budget set-key-vault`

::usage[vh s3-gateway budget set-key-vault <access_key_or_name> --vault <vault> --monthly <amount> [--mode <mode>] [--currency <currency>] [--no-require-verified-catalog] [--allow-stale-catalog]]

::docs-table[vh s3-gateway budget set-key-vault]{kind="options" from="cli:s3-gateway budget set-key-vault" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |
| `--monthly` |  | `amount` |  | yes | Monthly cost cap. |
| `--mode` |  | `mode` |  | no | Budget mode: report, warn, or enforce. |
| `--currency` |  | `currency` |  | no | Currency code. |
| `--no-require-verified-catalog` |  | `flag` |  | no | Allow unverified provider pricing catalogs. |
| `--allow-stale-catalog` |  | `flag` |  | no | Allow stale provider pricing catalogs. |

### `vh s3-gateway budget list`

::usage[vh s3-gateway budget list [--key <access-key-or-name>] [--vault <vault>] [--json]]

::docs-table[vh s3-gateway budget list]{kind="options" from="cli:s3-gateway budget list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--key` |  | `access-key-or-name` |  | Access key ID or credential name. |
| `--vault` |  | `vault` |  | Vault ID or name. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway budget disable-key`

::usage[vh s3-gateway budget disable-key <access_key_or_name>]

### `vh s3-gateway budget disable-key-vault`

::usage[vh s3-gateway budget disable-key-vault <access_key_or_name> --vault <vault>]

::docs-table[vh s3-gateway budget disable-key-vault]{kind="options" from="cli:s3-gateway budget disable-key-vault" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--vault` |  | `vault` |  | yes | Vault ID or name. |

### `vh s3-gateway budget ledger`

::usage[vh s3-gateway budget ledger [--key <access-key-or-name>] [--vault <vault>] [--limit <N>] [--json]]

::docs-table[vh s3-gateway budget ledger]{kind="options" from="cli:s3-gateway budget ledger" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--key` |  | `access-key-or-name` |  | Access key ID or credential name. |
| `--vault` |  | `vault` |  | Vault ID or name. |
| `--limit` |  | `N` |  | Maximum rows. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

### `vh s3-gateway budget status`

::usage[vh s3-gateway budget status [--key <access-key-or-name>] [--vault <vault>] [--limit <N>] [--json]]

::docs-table[vh s3-gateway budget status]{kind="options" from="cli:s3-gateway budget status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--key` |  | `access-key-or-name` |  | Access key ID or credential name. |
| `--vault` |  | `vault` |  | Vault ID or name. |
| `--limit` |  | `N` |  | Maximum ledger rows. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |
