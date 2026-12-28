---
title: Price Budgets
description: Configure global, provider, and vault-level price budgets for S3/R2 operations.
order: 320
status: published
tags:
  - cost-control
  - pricing
  - budgets
---

# Price Budgets

Price budgets estimate provider cost before remote work runs. They can report, warn, or enforce global, provider-level, and vault-level limits.

## Quick answer

```bash
vh pricing budget set-vault archive --mode report --max-run 0.25    # start by reporting
vh pricing budget status                                            # check it
vh pricing budget set-vault archive --mode enforce --max-run 0.25   # enforce once estimates match your bill
```

Pick a [scope](#scopes) and a [mode](#modes). Start with `report`, move to `warn`, then `enforce`.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Scopes

::docs-table[Price budget scopes]{kind="generic"}
| Scope | Applies to | Set with | Example |
| --- | --- | --- | --- |
| Global | All priced storage operations | `vh pricing budget set-global` | Cap all S3/R2 sync work to a daily limit. |
| Provider | One provider: `aws-s3` or `cloudflare-r2` | `vh pricing budget set-provider <provider>` | Enforce tighter rules on AWS than R2. |
| Vault | One vault | `vh pricing budget set-vault <vault>` | Give a large archive vault its own run limit. |

## Modes

A budget's mode is one of `off | report | warn | enforce`. When `--mode` is omitted, a price budget only reports.

::docs-table[Price budget modes]{kind="generic"}
| Mode | Behavior |
| --- | --- |
| `off` | Policy is disabled. |
| `report` | Estimate and record cost without warning or blocking. |
| `warn` | Warn when limits are exceeded. |
| `enforce` | Block work that exceeds policy unless an approved override is consumed. |

Start with `report`, move to `warn`, then move to `enforce` after the estimates match your expectations.

## Limits

::docs-table[Price budget limits]{kind="options"}
| Option | Type | Default | Summary |
| --- | --- | --- | --- |
| `--max-run` | `amount` | | Maximum estimated cost for one operation or sync run. |
| `--max-daily` | `amount` | | Maximum estimated cost per day. |
| `--max-monthly` | `amount` | | Maximum estimated cost per month. |
| `--currency` | `code` | | Currency code, usually `USD`. |

Examples:

```bash
vh pricing budget set-global --mode warn --max-daily 5 --currency USD
vh pricing budget set-provider aws-s3 --mode enforce --max-run 1 --max-daily 10
vh pricing budget set-vault archive --mode report --max-run 0.25
```

Who may set what, on the CLI and in the web console alike:

- Global and provider budgets are for super admins only. A provider budget must name a supported provider (`aws-s3` or `cloudflare-r2`).
- A vault budget needs permission to edit that vault. Owning the vault is not enough on its own, so an owner can't remove a budget an admin imposed.
- Only S3/R2 vaults carry price budgets.

## Catalog Freshness

Price estimates depend on the signed price catalog of the [pricing source](/reference/configuration#pricing-source) you chose. Estimates are public list prices, not your invoice. A catalog is current for 72 hours from publication; after that it is stale, and estimates from it are marked STALE. Policy options decide what a policy does with a stale catalog (`--max-catalog-age` is in seconds since publication, so with a 72-hour catalog `--allow-stale-catalog` only helps together with a `--max-catalog-age` above 259200):

```bash
vh pricing budget set-global \
  --mode warn \
  --max-daily 5 \
  --allow-stale-catalog \
  --max-catalog-age 43200
```

Every catalog the server uses has a verified signature, and every policy refuses an estimate from an unverified one; there is no option to allow it. Leave out `--allow-stale-catalog` on enforcement policies when stale pricing would be unacceptable.

## What a Provider Calls a GB

Vaulthalla writes sizes in GB of 1,000,000,000 bytes. Amazon S3, Wasabi and DigitalOcean Spaces bill a GB of 1,073,741,824 bytes, and
estimates for them count that way, so 100 GB in Vaulthalla is billed as 93.1 of theirs. Storj bills 1,000,000,000. Backblaze B2 and
Cloudflare R2 don't say which they mean; estimates take 1,000,000,000, which is never too low.

## When Prices Are Unavailable

Choosing a pricing source turns on no budget, and a missing catalog never turns a configured budget off. When a budgeted operation (a sync run, a remote read, an S3 gateway request, a remote attach) can't be priced, each policy that applies to it does this:

::docs-table[Budget behaviour without current prices]{kind="generic"}
| Mode | Current prices | Stale prices | Unavailable (no source chosen, no authorized catalog, nothing fetched or published yet) | Pricing administratively disabled |
| --- | --- | --- | --- | --- |
| `off` | Not evaluated. | Not evaluated. | Not evaluated. | Not evaluated. |
| `report` | Recorded. | Proceeds; recorded as a warning that the budget can't be evaluated, unless `--allow-stale-catalog` and the age limit let it be priced. | Proceeds; recorded as a warning that the budget can't be evaluated, with the reason. | Same as unavailable. |
| `warn` | Warns when a limit would be exceeded. | As `report`. | As `report`. | Same as unavailable. |
| `enforce` | Blocks work that would exceed a limit (an approved override lets one run through). | Blocked, unless `--allow-stale-catalog` and the age limit let it be priced. | Blocked: a sync stalls with the reason, a gateway request or remote read is refused. An override does not apply. | Same as unavailable. |

Work no budget applies to is never blocked for want of prices.

A storage tier the catalog has no price for (AWS `onezone_ia`, `intelligent_tiering`, `glacier_ir`, `glacier` and
`deep_archive`) counts as unavailable, with the tier named in the reason: `report` and `warn` go on, `enforce` blocks.

## Status And Ledger

List policies:

```bash
vh pricing budget list
```

Check current status:

```bash
vh pricing budget status
```

Read recent ledger entries:

```bash
vh pricing budget ledger --limit 100
```

Disable policies:

```bash
vh pricing budget disable-global
vh pricing budget disable-provider aws-s3
vh pricing budget disable-vault archive
```

## Web Console

Use the **Cost control** page for interactive policy management. It exposes policy editors, status, ledger views, notifications, and override handling.

## How Price Budgets Interact With Request Budgets

Request budgets and price budgets evaluate different risks:

- Request budgets cap operation counts and downloaded bytes.
- Price budgets cap estimated currency exposure.

A sync can pass one and fail the other. For example, a run might have few requests but high download cost, or many cheap requests that exceed the LIST budget. Use both for production S3/R2 vaults.

## Enforcement Stalls

When price enforcement blocks work, the sync event should stop before remote work proceeds. Inspect:

```bash
vh pricing budget status
vh pricing budget ledger --limit 50
vh vault sync dry-run <vault>
```

If the run is intentional, raise the appropriate policy or approve an override through the operator flow.

:::related
- [Request Budgets](/cost-control/request-budgets) Operation-count limits on the sync policy.
- [S3 Cost Guardrails Runbook](/admin/s3-cost-guardrails) The operating procedure for large buckets.
- [vh pricing](/cli/pricing) Every `vh pricing` command and option.
- [Users, Groups And Roles](/admin/users-groups-roles) Who may edit a vault's budget.
:::
