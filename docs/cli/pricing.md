---
title: vh pricing
navTitle: pricing
description: Reference for vh pricing - the pricing source policy, the price catalog's status, and global, provider and vault price budget policies for S3 sync.
order: 131
status: published
tags:
  - cli
  - reference
---

# vh pricing

`vh pricing source` shows or chooses where this server may get storage prices from, and `vh pricing status` shows the
price catalog's state. `vh pricing budget` sets the opt-in price budgets that S3 sync checks before work that costs
money. Scopes are global, provider and vault; modes are `off`, `report`, `warn` and `enforce`. Price budgets are
separate from request budgets. See [Pricing Source](/reference/configuration#pricing-source) and
[Price Budgets](/cost-control/price-budgets).

```bash
vh pricing source
vh pricing source set sovereign
vh pricing status
vh pricing budget set-global --mode warn --max-daily 5 --currency USD
vh pricing budget set-provider aws-s3 --mode enforce --max-run 1 --max-daily 10
vh pricing budget set-vault <vault> --mode report --max-run 0.25
vh pricing budget status
vh pricing budget ledger --limit 100
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh pricing]{#vh-pricing-commands kind="commands" from="cli:pricing" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `source` |  |  |  | Show or choose the pricing source policy. |
| `status` |  |  | read | Show the price catalog's state. |
| `budget` |  | `budgets` |  | Manage opt-in S3 price budget policies. |

## `vh pricing source`

`vh pricing source` (or `vh pricing source show`) prints the policy. `vh pricing source set` takes `sovereign` (Full
Sovereignty: this server's own price bot and independent publishers you configure, nothing from Vaulthalla Cloud) or
`cloud-fallback` (Sovereignty with Cloud Fallback: Vaulthalla Cloud's signed price catalog as well, fetched while this
server has no current prices of its own). Super admins only.
Choosing a source turns on no budget and no enforcement. Agents (MCP) cannot set it.

::docs-table[vh pricing source]{#vh-pricing-source-commands kind="commands" from="cli:pricing source" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `show` |  | `get` | read | Show where this server may get storage prices from (also `vh pricing source`). |
| `set` | `<policy>` |  | write | Choose where this server may get storage prices from (super admins). |

### `vh pricing source set`

::usage[vh pricing source set <policy>]

## `vh pricing status`

::usage[vh pricing status]

Prints the source policy, whether pricing is administratively disabled, whether this server may fetch and from where
(or why not), the last fetch, the active catalog (its publisher's key id and origin, `hosted` or `independent`, when it
was published and when it expires), each provider's last confirmed prices and whether its last check failed, every
cached catalog and whether the policy permits it, and the plain state: `current`, `stale` or `unavailable`, with the
reason. Its last section is this server's own price bot ([Managed Price Bot](/reference/configuration#managed-price-bot)):
its state (`not_installed`, `not_needed`, `starting`, `running`, `backing_off` or `refused`, with the reason), version
and runtime contract, process id, the providers it covers, its last publish, how it last exited and when it is started
again.

## `vh pricing budget`

::docs-table[vh pricing budget]{#vh-pricing-budget-commands kind="commands" from="cli:pricing budget" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List S3 price budget policies. |
| `set-global` |  |  | write | Set the global S3 price budget policy. |
| `set-provider` | `<provider>` |  | write | Set a provider-scoped S3 price budget policy. |
| `set-vault` | `<vault>` |  | write | Set a vault-scoped S3 price budget policy. |
| `disable-global` |  |  | write | Disable the global S3 price budget policy. |
| `disable-provider` | `<provider>` |  | write | Disable a provider-scoped S3 price budget policy. |
| `disable-vault` | `<vault>` |  | write | Disable a vault-scoped S3 price budget policy. |
| `status` |  |  | read | Show S3 price budget policy and ledger status. |
| `ledger` |  |  | read | List recent S3 price budget ledger rows. |

### `vh pricing budget list`

::usage[vh pricing budget list]

### `vh pricing budget set-global`

::usage[vh pricing budget set-global [options]]

::docs-table[vh pricing budget set-global]{kind="options" from="cli:pricing budget set-global" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--mode` |  | `off\|report\|warn\|enforce` |  | Budget policy mode. |
| `--currency` |  | `currency` |  | Budget currency. |
| `--max-run` |  | `amount` |  | Maximum per-run budget-safe S3 cost. |
| `--max-daily` |  | `amount` |  | Maximum daily budget-safe S3 cost. |
| `--max-monthly` |  | `amount` |  | Maximum monthly budget-safe S3 cost. |
| `--max-catalog-age` |  | `seconds` |  | Maximum stale catalog age in seconds. |
| `--allow-stale-catalog` |  | `flag` |  | Allow stale verified pricing catalog cache. |
| `--no-require-verified-catalog` |  | `flag` |  | Do not require a strictly verified pricing catalog. |

### `vh pricing budget set-provider`

::usage[vh pricing budget set-provider <provider> [options]]

::docs-table[vh pricing budget set-provider]{kind="options" from="cli:pricing budget set-provider" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--mode` |  | `off\|report\|warn\|enforce` |  | Budget policy mode. |
| `--currency` |  | `currency` |  | Budget currency. |
| `--max-run` |  | `amount` |  | Maximum per-run budget-safe S3 cost. |
| `--max-daily` |  | `amount` |  | Maximum daily budget-safe S3 cost. |
| `--max-monthly` |  | `amount` |  | Maximum monthly budget-safe S3 cost. |
| `--max-catalog-age` |  | `seconds` |  | Maximum stale catalog age in seconds. |
| `--allow-stale-catalog` |  | `flag` |  | Allow stale verified pricing catalog cache. |
| `--no-require-verified-catalog` |  | `flag` |  | Do not require a strictly verified pricing catalog. |

### `vh pricing budget set-vault`

::usage[vh pricing budget set-vault <vault> [options]]

::docs-table[vh pricing budget set-vault]{kind="options" from="cli:pricing budget set-vault" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--mode` |  | `off\|report\|warn\|enforce` |  | Budget policy mode. |
| `--currency` |  | `currency` |  | Budget currency. |
| `--max-run` |  | `amount` |  | Maximum per-run budget-safe S3 cost. |
| `--max-daily` |  | `amount` |  | Maximum daily budget-safe S3 cost. |
| `--max-monthly` |  | `amount` |  | Maximum monthly budget-safe S3 cost. |
| `--max-catalog-age` |  | `seconds` |  | Maximum stale catalog age in seconds. |
| `--allow-stale-catalog` |  | `flag` |  | Allow stale verified pricing catalog cache. |
| `--no-require-verified-catalog` |  | `flag` |  | Do not require a strictly verified pricing catalog. |

### `vh pricing budget disable-global`

::usage[vh pricing budget disable-global]

### `vh pricing budget disable-provider`

::usage[vh pricing budget disable-provider <provider>]

### `vh pricing budget disable-vault`

::usage[vh pricing budget disable-vault <vault>]

### `vh pricing budget status`

::usage[vh pricing budget status]

### `vh pricing budget ledger`

::usage[vh pricing budget ledger [--limit <limit>]]

::docs-table[vh pricing budget ledger]{kind="options" from="cli:pricing budget ledger" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit ledger rows. |
