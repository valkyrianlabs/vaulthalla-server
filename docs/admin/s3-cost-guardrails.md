---
title: S3 Cost Guardrails Runbook
description: Operate S3 and R2 sync safely with request budgets, inventory imports, event ingestion, dry-runs, and reconcile windows.
order: 20
status: published
tags:
  - admin
  - cost-control
  - s3
  - r2
---

# S3 Cost Guardrails Runbook

Vaulthalla S3 vaults apply a non-unlimited request budget by default. New S3 sync policies start with the `balanced` preset unless an operator changes the policy with `vh vault sync set`. This runbook is the procedure; the budget fields and modes are in [Cost Control](/cost-control).

:::toc[On this page]{depth="3" theme="compact"}
:::

## Quick answer: a sync stalled on a budget

```bash
vh vault sync info <vault>      # read the stall reason and the current budget
vh vault sync dry-run <vault>   # see the request pressure of the next plan
```

Raise only the exhausted field instead of switching to `unlimited`, for example `vh vault sync set <vault> --s3-budget-get 2000`. A stall is a safety stop, not an error; see [Failure Modes](#failure-modes).

## Budget Presets

Use presets for predictable defaults, then override individual fields only when the workload needs it:

```bash
vh vault sync set <vault> --s3-budget-preset conservative
vh vault sync set <vault> --s3-budget-preset balanced
vh vault sync set <vault> --s3-budget-preset bulk
vh vault sync set <vault> --s3-budget-preset unlimited
```

Individual flags override the selected preset:

```bash
vh vault sync set <vault> --s3-budget-preset conservative --s3-budget-get 25
```

::docs-table[Recommended starting points]{kind="generic"}
| Preset | Use it for |
| --- | --- |
| `conservative` | Small buckets, exploratory imports, or operators validating a new policy. |
| `balanced` | The default for normal small-to-medium buckets. |
| `bulk` | Planned high-volume imports or maintenance windows. |
| `unlimited` | Controlled one-off operations where S3 cost is already bounded externally. |

## Small-Bucket Setup

:::steps

### Create the S3 vault

Create it normally. The `balanced` budget is applied to new S3 sync policies by default.

### Confirm the budget

```bash
vh vault sync info <vault>
```

### Run a normal sync

```bash
vh vault sync <vault>
```

If the event stalls with a budget reason, raise only the exhausted budget field.

### Leave the index age alone

Leave `max_remote_index_age` at its default unless the bucket is updated exclusively through Vaulthalla or event ingestion is known to be reliable.

:::

## Large-Bucket Setup

Avoid starting with a full ListObjectsV2 scan on large buckets.

:::steps

### Set a LIST budget

Configure `conservative` or a custom LIST budget before the first run.

### Import S3 Inventory

Import it first when available ([below](#import-s3-inventory-first)).

### Enable event ingestion

It keeps the remote index warm ([below](#event-ingestion-path)).

### Dry-run

```bash
vh vault sync dry-run <vault>
```

This inspects planned request pressure from the local remote index.

### Reconcile in a maintenance window

Only with an explicit LIST budget or `--allow-list-scan` ([below](#reconcile)).

### Set a freshness window

Match it to the event or inventory cadence:

```bash
vh vault sync set <vault> --max-remote-index-age 24h
```

:::

## Import S3 Inventory First

Use S3 Inventory for the first remote index when the bucket may contain many objects:

```bash
vh vault sync inventory <vault> --file inventory.csv
```

For CSVs without a header:

```bash
vh vault sync inventory <vault> --file inventory.csv --schema bucket,key,size,last_modified_date,etag,storage_class
```

Inventory import indexes object metadata and publishes the Vaulthalla manifest without downloading object bodies.

## Event-Ingestion Path

Use S3 event notifications to keep the index current after the initial import:

```bash
vh vault sync events <vault> --file s3-events.json
```

ObjectCreated events upsert index rows. ObjectRemoved events delete index rows. When S3 provides object sequencers, older events do not overwrite newer index state. Manifest objects under `.vaulthalla/` are ignored.

`vh vault sync info <vault>` reports the remote index source, indexed time, manifest ETag, manifest generated time, object count, and fresh/stale status. If the local index is older than `max_remote_index_age` and the manifest cannot be refreshed, sync stalls instead of silently trusting stale data.

## Reconcile

`vh vault sync reconcile` performs an explicit ListObjectsV2 pass. It requires one of:

- a configured `--s3-budget-list` value on the sync policy, or
- the explicit `--allow-list-scan` flag.

When a prior index exists, the command prints a rough pre-run estimate of one LIST request per 1,000 indexed objects. Use this estimate to choose a LIST budget before running reconcile on a large bucket.

For an encrypted vault, update versions up to 1.43.0 first ([why](/vaults/sync#reconcile)).

## Dry Run

Use dry-run before changing a budget or launching a large sync:

```bash
vh vault sync dry-run <vault>
```

By default, dry-run is local-index-only: it reads local database state and does not call S3, refresh manifest state, or mutate the remote object index. It builds the next sync plan from the local files and remote index, and prints estimated LIST, HEAD, GET, PUT, COPY, DELETE, body-download bytes, upload bytes, cache/index-only objects, and archive-tier body downloads skipped.

Use an explicit refresh only when the operator is allowed to trigger sync work:

```bash
vh vault sync dry-run <vault> --refresh-index
vh vault sync dry-run <vault> --refresh-remote-index
```

`--refresh-index` may use S3 HEAD/GET requests to refresh the remote index manifest before planning and requires sync trigger permission (`vault.sync.action.trigger`). Without a local remote index, or when the local index is stale, default dry-run refuses to invent a plan; import Inventory, ingest events, reconcile, or run dry-run with `--refresh-index`.

## Failure Modes

When a budget is exceeded, the sync event is marked `stalled` and `stall_reason` contains the budget reason. Budget exhaustion should not appear as a generic sync `error` unless another exception occurs after the budget failure.

::docs-table[Budget failure behavior]{kind="generic"}
| Situation | What happens |
| --- | --- |
| A budget is exhausted | The event is `stalled` with the budget reason in `stall_reason`. |
| Downloaded-byte budget | Checked before planned body downloads and during body transfer callbacks. Cache remote-only indexing is tracked as index work and does not count as downloaded traffic. |
| Manifest publish loses a race | Manifest publishes use conditional S3 PUTs when an ETag is known. Vaulthalla reloads the latest manifest, replays the local index mutations, and retries a bounded number of times. |
| Repeated manifest conflicts | The sync stalls with a manifest conflict reason instead of silently losing updates. |
| Local index stale and manifest can't refresh | The sync stalls instead of trusting stale data. |

:::related
- [Request Budgets](/cost-control/request-budgets) Fields, custom limits and index freshness.
- [Price Budgets](/cost-control/price-budgets) Currency limits with `off | report | warn | enforce`.
- [S3 And R2 Vaults](/vaults/s3-r2-vaults) Creating the vault and choosing a sync strategy.
- [Vault Sync](/vaults/sync) How cache, sync and mirror strategies work.
:::
