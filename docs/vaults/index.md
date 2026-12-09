---
title: Vaults
description: Choose a vault type, then find the page for the task - local and S3/R2 vaults, managed buckets, sync, file access, encryption, key export, backup, file recovery and vault roles.
order: 200
status: published
tags:
  - vaults
  - storage
---

# Vaults

A vault is the main storage boundary in Vaulthalla. It defines where file bodies live, how sync behaves, which users and groups can access content, and which encryption and cost controls apply.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Pick A Vault Type

Vaulthalla has two vault types. A third column covers the usual way to create the second: let Vaulthalla create or adopt the bucket for you.

::docs-table[Vault types compared]{kind="generic"}
| Aspect | Local vault | S3/R2 vault (your bucket) | S3/R2 vault on a managed bucket |
| --- | --- | --- | --- |
| File bodies live | In Vaulthalla-managed local state on the host | In an AWS S3, Cloudflare R2 or other S3-compatible bucket, with an optional local cache | Same as an S3/R2 vault, in a bucket Vaulthalla created or adopted |
| Needs | Disk space on the host | An upstream provider credential (`vh api-key`) and an existing bucket | A credential with provider administration turned on (AWS S3, Cloudflare R2, Backblaze B2) |
| Create with | `vh vault create <name> --local` | `vh vault create <name> --s3 --bucket <bucket>` | `vh vault create <name> --s3 --bucket-mode create --generate-bucket` (or `--bucket <name>`; `adopt` for an existing bucket) |
| Sync | Local conflict policy only | `cache`, `sync` or `mirror` strategy, request and price budgets, remote index | As S3/R2, plus event-driven sync on AWS S3 and Cloudflare R2 |
| Bucket upkeep | None | You | Vaulthalla: inventory, protection locks, lifecycle rules, cleanup |
| Best for | Low-latency, single-host storage without cloud credentials | Remote object storage, cloud-backed archives, large buckets | Vaults whose bucket Vaulthalla should run end to end |
| Backup | Local state plus PostgreSQL plus exported recovery material | The bucket, plus your recovery kit or key export | The same as an S3/R2 vault |
| Read more | [Local Vaults](/vaults/local-vaults) | [S3 And R2 Vaults](/vaults/s3-r2-vaults) | [Managed Upstream Buckets](/vaults/upstream-buckets) |

The S3 gateway is a separate protocol surface, not a third vault type: use it when AWS CLI, rclone, MinIO mc, SDKs or apps should talk to Vaulthalla through the S3 protocol. See [S3 Gateway](/s3-gateway) and [Vaults Exposed Through S3 Gateway](/vaults/s3-gateway).

### Create A Vault

Local:

```bash
vh vault create docs --local --desc "Team documents" --quota 50G
```

S3/R2, in an existing bucket:

```bash
vh vault create archive \
  --s3 \
  --api-key r2-main \
  --bucket vaulthalla-archive \
  --sync-strategy cache \
  --encrypt
```

Vaulthalla also creates the vault from the web console under **New vault**.

## Find The Right Page

:::cards{columns="3"}

:::card[Create a local vault]{href="/vaults/local-vaults" linkScope="title"}
Quota, conflict policy and backup notes for host-local storage.
:::

:::card[Connect an S3 or R2 bucket]{href="/vaults/s3-r2-vaults" linkScope="title"}
Provider credentials, create options, attach and detach a bucket, remote access.
:::

:::card[Let Vaulthalla manage the bucket]{href="/vaults/upstream-buckets" linkScope="title"}
Create or adopt buckets, protection locks, lifecycle rules and cleanup.
:::

:::card[Choose a sync strategy]{href="/vaults/sync" linkScope="title"}
`cache`, `sync` and `mirror`, dry-runs, conflicts and budget stalls.
:::

:::card[Sync from bucket events]{href="/vaults/event-sync" linkScope="title"}
Pick up changes made by other applications within seconds.
:::

:::card[Open vault files]{href="/vaults/filesystem-access" linkScope="title"}
Linux mount, `vh fs`, the web console and the S3 gateway.
:::

:::card[Understand encryption]{href="/vaults/encryption" linkScope="title"}
Master keys, per-vault keys, upstream encryption and what a provider can see.
:::

:::card[Export keys and secrets]{href="/vaults/secrets-and-key-export" linkScope="title"}
Vault key export, recovery kit, internal secrets and key restore.
:::

:::card[Back up and restore a host]{href="/vaults/backup-and-recovery" linkScope="title"}
The recovery set for a whole installation.
:::

:::card[Bring back earlier file versions]{href="/vaults/recovery" linkScope="title"}
Snapshots, local versioning and provider versioning.
:::

:::card[Delete or restore a vault]{href="/vaults/deleting-vaults" linkScope="title"}
The retention window and what is kept after a delete.
:::

:::card[Mirror a vault to a second server]{href="/mirroring" linkScope="title"}
Linked servers and mirrored vaults.
:::

:::card[See the opaque vaults hosted here]{href="/vaults/opaque-vaults" linkScope="title"}
Vaults held as ciphertext for a key owner elsewhere: read-outs and the dump.
:::

:::

## Metadata And File Bodies

Vaulthalla stores runtime metadata in PostgreSQL: users, groups, roles, vault definitions, sync policy, remote indexes, shares, audit state and encryption key records. File bodies are stored according to the vault type:

- Local vault file bodies live under Vaulthalla-managed local state.
- S3/R2 vault file bodies live in the configured upstream provider bucket, with optional local cache state depending on the sync strategy.

This split matters for backup. A usable disaster recovery plan needs PostgreSQL data, Vaulthalla config and state, and exported recovery material. See [Backup And Recovery](/vaults/backup-and-recovery). To hand an external backup tool read-only credentials for one vault, see [Vault Read Grants](/vaults/read-grants).

Earlier versions of files and folders can be restored from local snapshots, local versions kept on every change, or, for AWS S3 and Backblaze B2 vaults, the bucket's own object versions. Each vault chooses its recovery mode, and provider versioning is turned on only after a cost disclosure. See [File Recovery](/vaults/recovery). File recovery doesn't replace a backup.

## Reaching Vault Files

Every vault is reachable through the web console, `vh fs` and the S3 gateway. On Linux, the daemon also mounts vaults at `/mnt/vaulthalla`. The macOS server has no mount: Finder access comes from Vaulthalla Desktop. See [Filesystem Access](/vaults/filesystem-access) for the comparison.

## Ownership

Vault commands can target an explicit owner where supported:

```bash
vh vault info <vault> --owner <user-or-id>
vh vault delete <vault> --owner <user-or-id>
```

Ownership is useful when administrators manage vaults on behalf of users or teams. For scripts, prefer stable ids where possible.

Deleting a vault is reversible for a while: it disappears at once, can be restored with `vh vault restore` until the retention window ends, and its encryption key is kept for longer. See [Deleting And Restoring Vaults](/vaults/deleting-vaults).

## Vault Roles

Vault roles grant permissions inside a vault. Assign them to users or groups:

::docs-table[Vault role commands]{kind="commands"}
| Command | Summary |
| --- | --- |
| `vh vault role assign <vault> <role-id> --user alice` | Give a user a vault role. Use `--group operators` for a group. |
| `vh vault role list <vault>` | List the vault's role assignments. |
| `vh vault role override add <vault> --user alice --pattern "/finance/*" --download --disable` | Allow or deny one permission for a path pattern. |

Vault permissions include browsing, creating, downloading, deleting, renaming, moving, sharing, syncing, metadata, tag, version, file-lock, access and vault management capabilities. Path-level overrides can further allow or deny permissions for a pattern. See [vh vault](/cli/vault) for every option.

## Encryption

Vaults use per-vault encryption keys protected by TPM-backed master keys. S3/R2 vaults also have an upstream object encryption setting that controls whether object bodies written to the bucket are encrypted by Vaulthalla before upload.

Read [Encryption](/vaults/encryption) before changing `--encrypt`, `--no-encrypt`, key rotation or key export behavior.
