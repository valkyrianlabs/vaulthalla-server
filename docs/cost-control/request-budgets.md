---
title: Request Budgets
description: Configure S3 and R2 request budgets for LIST, HEAD, GET, PUT, COPY, DELETE, and downloaded bytes.
order: 310
status: published
tags:
  - cost-control
  - request-budgets
  - s3
  - r2
---

# Request Budgets

Request budgets limit how much S3/R2 request pressure a vault sync policy can spend. They are the first defense against accidental scans, runaway downloads, and surprise provider bills.

## Quick answer

A sync stalled on a budget: read the reason, then raise only the exhausted field.

```bash
vh vault sync info <vault>
vh vault sync set <vault> --s3-budget-get 2000
```

New S3 sync policies start with the `balanced` preset. See [Presets](#presets) to pick another and [Troubleshooting Budget Stalls](#troubleshooting-budget-stalls).

:::toc[On this page]{depth="3" theme="compact"}
:::

## Presets

Use presets first, then override individual fields only when needed:

```bash
vh vault sync set <vault> --s3-budget-preset conservative
vh vault sync set <vault> --s3-budget-preset balanced
vh vault sync set <vault> --s3-budget-preset bulk
vh vault sync set <vault> --s3-budget-preset unlimited
```

::docs-table[Request budget presets]{kind="generic"}
| Preset | Downloads per sync | Use for |
| --- | --- | --- |
| `conservative` | 1 GB | Unknown buckets, exploratory imports, or first sync tests. |
| `balanced` | 10 GB | Normal small-to-medium vaults. |
| `bulk` | 100 GB | Planned high-volume imports or maintenance windows. |
| `unlimited` | No limit | Controlled one-off work where cost is bounded outside Vaulthalla. |

A vault that got its preset before sizes counted in 1000 keeps the limit it has, to the byte: `balanced` is then 10.7 GB. Choosing the preset
again sets it to 10 GB.

## Custom Limits

Set specific request budgets:

```bash
vh vault sync set archive \
  --s3-budget-list 100 \
  --s3-budget-head 1000 \
  --s3-budget-get 1000 \
  --s3-budget-put 1000 \
  --s3-budget-copy 100 \
  --s3-budget-delete 1000 \
  --s3-budget-download-bytes 10GB
```

Clear a specific field with values such as `unlimited`, `none`, or `null`:

```bash
vh vault sync set archive --s3-budget-get unlimited
```

## Budget Fields

::docs-table[Request budget fields]{kind="generic"}
| Field | What it controls |
| --- | --- |
| `--s3-budget-list` | Bucket listing and reconcile scan pressure. |
| `--s3-budget-head` | Remote object metadata checks. |
| `--s3-budget-get` | Object GET requests and manifest reads. |
| `--s3-budget-put` | Single-request uploads and manifest writes during a sync pass. |
| `--s3-budget-copy` | Provider-side object copy operations. |
| `--s3-budget-delete` | Remote delete operations. |
| `--s3-budget-download-bytes` | What a sync pass may download: a size such as `10GB`, or a number of bytes. |

Each multipart sync upload gets a limit based on its size. The limit covers starting the upload, writing each part, completing the object, and the retries: six, and one more for every 100 parts. Sync includes those requests in its usage totals, failed ones too, and accounts for the retries when checking a monetary budget. Removing an upload that was stopped or cut off counts as one delete; a sync run spends at most half of its delete budget on those a stopped server left behind, and the next run goes on with the rest.

A part that fails because the connection dropped or the provider was busy is sent again up to six times, with growing pauses that add up to 45 to 90 seconds. A refused request or an untrusted certificate ends the upload at once.

## Remote Index Freshness

Set the maximum age of the local remote index:

```bash
vh vault sync set archive --max-remote-index-age 24h
```

Use `unlimited` only when another process guarantees the index is correct:

```bash
vh vault sync set archive --max-remote-index-age unlimited
```

If the index is stale and cannot be refreshed, sync stalls instead of trusting potentially wrong remote state.

## Large Bucket Pattern

For large existing buckets:

1. Create the vault with `conservative` request budgets.
2. Import S3 Inventory:

```bash
vh vault sync inventory <vault> --file inventory.csv
```

3. Ingest S3 events after the inventory point:

```bash
vh vault sync events <vault> --file s3-events.json
```

4. Dry-run:

```bash
vh vault sync dry-run <vault>
```

5. Reconcile only in a maintenance window:

```bash
vh vault sync reconcile <vault> --allow-list-scan
```

## Web Console

In the S3/R2 vault form, use the Cost Controls section to choose a request-budget preset or custom limits. The same form also controls sync interval, max remote-index age, sync strategy, conflict policy, and whether sync is enabled.

After saving, verify with:

```bash
vh vault sync info <vault>
```

## Troubleshooting Budget Stalls

```bash
vh vault sync info <vault>
vh vault sync dry-run <vault>
```

::docs-table[Budget stalls]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| Sync is `stalled` with a budget reason | One field is exhausted, for example LIST during reconcile. | Raise only that field (`--s3-budget-list`), or switch to inventory and event ingestion instead of making every request type unlimited. |
| Sync is `stalled` on index age | The local remote index is older than `--max-remote-index-age` and can't be refreshed. | Import S3 Inventory, ingest events, or reconcile ([Large Bucket Pattern](#large-bucket-pattern)). |

:::related
- [S3 Cost Guardrails Runbook](/admin/s3-cost-guardrails) Setup procedures, reconcile windows and failure modes.
- [Price Budgets](/cost-control/price-budgets) Currency limits, which are a separate system.
- [vh vault](/cli/vault#vh-vault-sync-set) The `vh vault sync set` options.
:::
