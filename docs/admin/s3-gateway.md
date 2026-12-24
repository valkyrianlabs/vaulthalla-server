---
title: S3 Gateway Administration
description: Manage S3 gateway service status, credentials, bucket bindings, budgets, and client snippets from the web console or CLI.
order: 30
status: published
tags:
  - admin
  - s3-gateway
  - operator
---

# S3 Gateway Administration

The S3 gateway is documented as a protocol surface in [S3 Gateway](/s3-gateway). This page covers the management work operators do after deciding to expose Vaulthalla vaults to downstream S3 clients.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Quick answer: give a client access

```bash
vh s3-gateway status                       # is the service ready?
vh s3-gateway enable                       # if not
vh s3-gateway creds create laptop --json   # the secret access key is printed once
vh s3-gateway bucket bind photos --vault 12 --mode local
```

The secret access key is shown only once, so copy it immediately. A credential is not access by itself: it needs a bucket bound to a vault and a role that allows the operation. Client examples are in [S3 Gateway Clients](/s3-gateway/clients).

## Web Console

Open **S3 gateway** (under Storage & cost) in the web console. On that page you can:

- Check service status, readiness, configured endpoint, and request counters.
- Create gateway credentials for downstream S3 clients and copy the secret access key (shown only once).
- Edit credential scope, expiry, description, local/cache budget enforcement, default gateway vault role, selected vaults, per-vault role exceptions, and path overrides.
- Create local gateway buckets and bind existing local or S3/R2 vaults.
- Save, disable, inspect, and troubleshoot gateway key and key/vault budgets.
- Review recent budget ledger rows and budget status.
- Copy client snippets for AWS CLI and MinIO mc.

The full model behind these controls is in [Credentials And Scopes](/s3-gateway/credentials-and-scopes), [Buckets](/s3-gateway/buckets), and [Cost Controls](/s3-gateway/cost-controls).

## Credential Scopes

Gateway authorization is RBAC-native: the principal user's Vaulthalla RBAC is always the ceiling.

::docs-table[Credential scopes]{kind="generic"}
| Scope | What it grants |
| --- | --- |
| `user_access` | Uses only the principal user's RBAC. |
| `vault_allowlist` | Uses the selected vaults plus a key-level default vault role, default overrides, and optional per-vault exceptions. |
| `global` | Covers gateway bucket bindings but still requires a key-level default vault role. |

- Assigning a gateway credential to a principal other than the actor requires `admin.s3_gateway.assign_principal`.
- Local gateway bucket creation is self-service for the actor when they have normal vault-create permission for themselves. Creating for another owner requires S3 gateway bucket-management authority (`admin.s3_gateway.manage_buckets`) plus vault-create authority for that owner.
- Bucket bindings are routing: downstream bucket name to Vaulthalla vault. They do not grant access to gateway credentials.

## CLI Equivalents

Service:

```bash
vh s3-gateway status
vh s3-gateway enable
vh s3-gateway disable
```

Credentials:

```bash
vh s3-gateway creds create laptop --json
vh s3-gateway creds list
vh s3-gateway creds revoke VH...
vh s3-gateway creds scope backup show
vh s3-gateway creds scope backup set --scope vault-allowlist --default-role reader --selected-vault archive
vh s3-gateway creds role assign backup --vault archive --role contributor
vh s3-gateway creds role override add backup --vault archive --pattern "/private/*" --permission download --effect deny
vh s3-gateway creds role override list backup --vault archive
vh s3-gateway creds role override remove backup --vault archive 42
vh s3-gateway creds role revoke backup --vault archive
```

`vh s3-gateway creds scope allow-vault` and boolean create flags remain compatibility shorthand only. They are converted into selected vaults, an inferred default role, and per-vault exceptions only when needed.

Buckets:

```bash
vh s3-gateway bucket list
vh s3-gateway bucket bind photos --vault 12 --mode local
vh s3-gateway bucket create-local archive
vh s3-gateway bucket create-remote-cache edge --api-key r2-main --upstream-bucket origin --encrypt
vh s3-gateway bucket backfill archive --calculate-etags
```

Budgets:

```bash
vh s3-gateway budget set-key backup --monthly 5 --mode enforce --currency USD
vh s3-gateway budget set-key-vault backup --vault archive --monthly 2 --mode enforce
vh s3-gateway budget list --key backup
vh s3-gateway budget disable-key backup
vh s3-gateway budget disable-key-vault backup --vault archive
vh s3-gateway budget status --key backup
vh s3-gateway budget ledger --key backup --limit 50
```

The complete option lists are in [vh s3-gateway](/cli/s3-gateway).

:::related
- [S3 Gateway Setup](/s3-gateway/setup) Service enablement, direct listener access, managed nginx S3-domain endpoints, and path-style SigV4 behavior.
- [S3 Gateway Clients](/s3-gateway/clients) AWS CLI, rclone, and MinIO mc examples.
- [S3 Gateway Semantics](/s3-gateway/semantics) What a bucket holds, LIST, HEAD, GET, PUT, DELETE, ETags, multipart uploads, and limitations.
- [Users, Groups And Roles](/admin/users-groups-roles) The `admin.s3_gateway.*` permissions and vault roles.
:::
