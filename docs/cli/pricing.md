---
title: vh pricing
navTitle: pricing
description: Reference for vh pricing budget - global, provider and vault price budget policies for S3 sync, their status and ledger.
order: 131
status: published
tags:
  - cli
  - reference
---

# vh pricing

`vh pricing budget` sets the opt-in price budgets that S3 sync checks before work that costs money. Scopes are global,
provider and vault; modes are `off`, `report`, `warn` and `enforce`. Price budgets are separate from request budgets.
See [Price Budgets](/cost-control/price-budgets).

```bash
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
| `budget` |  | `budgets` |  | Manage opt-in S3 price budget policies. |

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
