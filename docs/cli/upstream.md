---
title: vh upstream
navTitle: upstream
description: Reference for vh upstream - provider administration of AWS S3, Cloudflare R2 and Backblaze B2 accounts, bucket locks, lifecycle, adoption, cleanup and event-driven sync.
order: 116
status: published
tags:
  - cli
  - reference
---

# vh upstream

An AWS S3, Cloudflare R2 or Backblaze B2 credential ([vh api-key](/cli/api-key)) can also administer its account's
buckets once provider administration is enabled on it. See [Managed Upstream Buckets](/vaults/upstream-buckets) for
what each provider supports and the permissions involved, and [Event-Driven Sync](/vaults/event-sync) for `events`.

```bash
vh upstream admin enable <api-key> [--provider-token | --clear-provider-token]
vh upstream buckets <api-key> [--state managed|adopted|unmanaged|protected] [--filter <text>] [--limit <n>]
vh upstream adopt-check <api-key> <bucket> [--max-objects <n>] [--sample <n>]
vh upstream protect <api-key> <bucket> --reason <text>
vh upstream cleanup <api-key> <bucket> [--preflight] [--confirm-token <token>] [--keep-bucket]
vh upstream events enable|disable|repair <vault>
```

Creating a vault together with a new bucket, or adopting an existing one, is `vh vault create --bucket-mode create`
or `adopt`; see [vh vault create](/cli/vault#vh-vault-create).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh upstream]{#vh-upstream-commands kind="commands" from="cli:upstream" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `admin` |  |  |  | Provider administration on an upstream API key. |
| `buckets` | `<api_key>` | `inventory, bucket-list` | read | List the account's buckets with what Vaulthalla knows about them (managed, adopted, unmanaged, protected). |
| `protect` | `<api_key> <bucket>` | `lock` | write | Lock a bucket: Vaulthalla will never probe, adopt, bind, configure, sync, empty or delete it. |
| `unprotect` | `<api_key> <bucket>` | `unlock` | destructive | Remove a bucket lock (admin.upstream.unprotect). |
| `inspect` | `<api_key> <bucket>` | `describe` | read | Show a bucket's region, versioning, object lock, lifecycle and event rules (Vaulthalla's and other applications'). |
| `lifecycle` | `<api_key> <bucket>` |  | destructive | Set or clear Vaulthalla's lifecycle rule on a managed or adopted bucket; other rules are kept. |
| `adopt-check` | `<api_key> <bucket>` | `admission` | read | Read-only admission check of an existing bucket before adopting it into a vault: object counts, encryption of a sample, versioning, object lock, blockers. |
| `detach` | `<api_key> <bucket>` |  | write | Give a managed or adopted bucket that no vault uses back: Vaulthalla removes its own rules and stops managing it. |
| `cleanup` | `<api_key> <bucket>` |  | destructive | Delete a bucket Vaulthalla created and every object version in it. |
| `events` |  |  |  | Event-driven sync of S3 vaults. |
| `audit` |  |  | read | The upstream control-plane audit log, newest first. |

## `vh upstream admin`

::docs-table[vh upstream admin]{#vh-upstream-admin-commands kind="commands" from="cli:upstream admin" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `enable` | `<api_key>` | `on` | write | Turn on provider administration (AWS S3, Cloudflare R2, Backblaze B2) for an upstream API key. |
| `disable` | `<api_key>` | `off` | write | Turn provider administration off (refused while an event subscription runs through the key). |
| `status` | `<api_key>` | `info, show` | read | Show administration status and the credential's capabilities. |

### `vh upstream admin enable`

::usage[vh upstream admin enable <api_key> [--provider-token] [--clear-provider-token]]

`--provider-token` is for Cloudflare R2 only.

::docs-table[vh upstream admin enable]{kind="options" from="cli:upstream admin enable" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--provider-token` |  | `flag` |  | Cloudflare R2: ask for the account API token (Queues Edit + Workers R2 Storage Edit) at a hidden prompt and store it sealed. |
| `--clear-provider-token` |  | `flag` |  | Remove the stored Cloudflare API token. |

### `vh upstream admin disable`

::usage[vh upstream admin disable <api_key>]

### `vh upstream admin status`

::usage[vh upstream admin status <api_key> [--probe] [--json]]

`--probe` checks what the credential can do without changing anything and marks each capability available or missing.
For a Backblaze B2 key, `lifecycle`, `versioning` and the two `events` capabilities are always missing: B2's
S3-compatible API has no lifecycle or event-notification calls and its buckets are always versioned, so
`upstream lifecycle` and event-driven sync are refused for B2 with that reason.

::docs-table[vh upstream admin status]{kind="options" from="cli:upstream admin status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--probe` |  | `flag` |  | Check the credential against the provider again. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream buckets`

::usage[vh upstream buckets <api_key> [--state managed|adopted|unmanaged|protected] [--filter <text>] [--limit <n>] [--page-token <token>] [--json]]

::docs-table[vh upstream buckets]{kind="options" from="cli:upstream buckets" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--state` |  | `managed\|adopted\|unmanaged\|protected` |  | Only buckets in this state. |
| `--filter` |  | `text` |  | Only bucket names containing this text. |
| `--limit` |  | `n` | `1000` | At most this many buckets. |
| `--page-token` |  | `token` |  | Continue a listing. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream protect`

::usage[vh upstream protect <api_key> <bucket> --reason <text>]

::docs-table[vh upstream protect]{kind="options" from="cli:upstream protect" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--reason` |  | `text` |  | yes | Why the bucket is protected (shown to everyone who sees it). |

## `vh upstream unprotect`

::usage[vh upstream unprotect <api_key> <bucket> [--yes]]

::docs-table[vh upstream unprotect]{kind="options" from="cli:upstream unprotect" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |

## `vh upstream inspect`

::usage[vh upstream inspect <api_key> <bucket> [--json]]

::docs-table[vh upstream inspect]{kind="options" from="cli:upstream inspect" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream lifecycle`

::usage[vh upstream lifecycle <api_key> <bucket> [options]]

::docs-table[vh upstream lifecycle]{kind="options" from="cli:upstream lifecycle" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--abort-multipart-days` |  | `n` |  | Abort incomplete multipart uploads after N days. |
| `--expire-days` |  | `n` |  | Delete current objects N days after creation (destructive). |
| `--expire-noncurrent-days` |  | `n` |  | AWS: delete old object versions after N days (destructive). |
| `--prefix` |  | `prefix` |  | Apply the rule to keys with this prefix only. |
| `--clear` |  | `flag` |  | Remove Vaulthalla's lifecycle rule. |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream adopt-check`

::usage[vh upstream adopt-check <api_key> <bucket> [--max-objects <n>] [--sample <n>] [--json]]

::docs-table[vh upstream adopt-check]{kind="options" from="cli:upstream adopt-check" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--max-objects` |  | `n` | `10000` | List at most N keys. |
| `--sample` |  | `n` | `16` | Read metadata of at most N sample objects. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream detach`

::usage[vh upstream detach <api_key> <bucket>]

## `vh upstream cleanup`

::usage[vh upstream cleanup <api_key> <bucket> [--confirm-token <token>] [--keep-bucket] [--preflight] [--json]]

::docs-table[vh upstream cleanup]{kind="options" from="cli:upstream cleanup" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--confirm-token` |  | `token` |  | Run the cleanup a preflight planned. |
| `--keep-bucket` |  | `flag` |  | Delete the objects but keep the (empty) bucket. |
| `--preflight` |  | `flag` |  | Only print the preflight. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream events`

::docs-table[vh upstream events]{#vh-upstream-events-commands kind="commands" from="cli:upstream events" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `enable` | `<vault>` | `on` | write | Subscribe an S3 vault's bucket for event-driven sync (AWS S3 → SQS, Cloudflare R2 → Queues). |
| `disable` | `<vault>` | `off` | write | Remove the vault's event subscription (Vaulthalla's rule, and the queue when unused). |
| `repair` | `<vault>` |  | write | Re-create whatever is missing for the vault's subscription and re-arm it. |
| `status` | `<vault>` | `info` | read | Event subscription, queue health and inbox counts for one vault, or for every S3 vault you may view when no vault is given. |

### `vh upstream events enable`

::usage[vh upstream events enable <vault> [--owner id|name] [--prefix <prefix>] [--foreign-objects import|ignore]]

::docs-table[vh upstream events enable]{kind="options" from="cli:upstream events enable" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--prefix` |  | `prefix` |  | Only keys with this prefix. |
| `--foreign-objects` |  | `import\|ignore` | `import` | Objects other tools uploaded (no Vaulthalla metadata): import or ignore. |

### `vh upstream events disable`

::usage[vh upstream events disable <vault> [--owner id|name]]

::docs-table[vh upstream events disable]{kind="options" from="cli:upstream events disable" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |

### `vh upstream events repair`

::usage[vh upstream events repair <vault> [--owner id|name]]

::docs-table[vh upstream events repair]{kind="options" from="cli:upstream events repair" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |

### `vh upstream events status`

::usage[vh upstream events status <vault> [--owner id|name] [--json]]

::docs-table[vh upstream events status]{kind="options" from="cli:upstream events status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh upstream audit`

::usage[vh upstream audit [--bucket <name>] [--limit <n>] [--json]]

::docs-table[vh upstream audit]{kind="options" from="cli:upstream audit" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--bucket` |  | `name` |  | Only entries for this bucket. |
| `--limit` |  | `n` | `100` | At most N entries. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |
