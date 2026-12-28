---
title: Local Vaults
description: Create and operate Vaulthalla vaults backed by local host storage.
order: 210
status: published
tags:
  - vaults
  - local-storage
---

# Local Vaults

Local vaults keep file bodies in Vaulthalla-managed local state on the host. They are the simplest vault type when the deployment does not need S3-compatible object storage.

```bash
vh vault create docs --local --desc "Team documents" --quota 50GB
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## When To Use A Local Vault

Use a local vault when:

- The host has enough disk for the stored data.
- You want simple operation without object-storage credentials.
- Low-latency local access matters.
- Backup tooling can capture local Vaulthalla state and PostgreSQL consistently.

Use an [S3/R2 vault](/vaults/s3-r2-vaults) when object-storage durability, remote bucket workflows, or cloud-side inventory and event tooling is part of the design. A local vault can be given a bucket later without changing its ID, keys, permissions or files ([Attaching A Bucket To A Local Vault](/vaults/s3-r2-vaults#attaching-a-bucket-to-a-local-vault)). To compare vault types side by side, see [Vaults](/vaults).

## Create

```bash
vh vault create docs \
  --local \
  --desc "Team documents" \
  --quota 50GB \
  --on-sync-conflict keep_both
```

::docs-table[vh vault create options for local vaults]{kind="options"}
| Option | Type | Default | Summary |
| --- | --- | --- | --- |
| `--desc` | `text` | | Human-readable vault description. |
| `--quota` | `size` | | Size limit such as `10GB`, or `unlimited`. |
| `--interval` | `duration` | | Sync interval. |
| `--owner` | `user` | | Create for a specific owner where permitted. |
| `--on-sync-conflict` | `overwrite\|keep_both\|ask` | | Local conflict policy. |

## Update

```bash
vh vault update docs --quota 100GB
vh vault update docs --on-sync-conflict ask
```

## Access Files

Use the web console's file browser, `vh fs`, the S3 gateway or, on Linux, the mount at `/mnt/vaulthalla`. [Filesystem Access](/vaults/filesystem-access) compares them.

Access is controlled by Vaulthalla roles and the daemon whichever way you reach the files. If a user can see the mount but cannot perform an operation, check the vault role assignment first.

## Sync Behavior

Local vault sync does not need S3 remote-index logic, request budgets, or S3 Inventory. Local conflict behavior is controlled by:

```bash
vh vault sync set docs --on-sync-conflict keep_both
vh vault sync info docs
```

::docs-table[Local conflict policies]{kind="terms"}
| Policy | Meaning |
| --- | --- |
| `overwrite` | Replace the older side with the chosen winner. |
| `keep_both` | Preserve both versions when a conflict is detected. |
| `ask` | Stall for operator or UI-directed resolution where supported. |

## Backup Considerations

Local vaults require backup of local Vaulthalla state in addition to PostgreSQL and exported recovery material. A PostgreSQL dump alone is not enough because it does not contain local file bodies.

See [Backup And Recovery](/vaults/backup-and-recovery). To bring back an earlier version of one file or folder, see [File Recovery](/vaults/recovery); it isn't a backup.
