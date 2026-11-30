---
title: S3 Gateway
navTitle: S3 Gateway
description: Expose Vaulthalla vaults through an S3-compatible endpoint for AWS CLI, rclone, MinIO mc, SDKs, and backup tools.
order: 260
status: published
tags:
  - s3-gateway
  - protocol
  - storage
  - operator
---

# S3 Gateway

The S3 gateway lets S3 clients such as AWS CLI, rclone, MinIO mc, SDKs and backup applications read and write Vaulthalla vaults. It is a protocol surface, not a vault type: a gateway bucket is an S3 bucket name bound to a vault, and an S3 object key maps to a vault-relative path.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Quick Start

The shortest path to a working bucket, run on the Vaulthalla host with the direct listener (`http://127.0.0.1:39000`). Remote clients reach the gateway over HTTPS instead: see [Setup](/s3-gateway/setup#managed-nginx-s3-domain-endpoint).

:::steps

### Enable the gateway

```bash
vh s3-gateway enable
vh s3-gateway status
```

The gateway is disabled by default. `status` reports the configured endpoint, readiness and request counters.

### Create a bucket

```bash
vh s3-gateway bucket create-local archive
```

This creates a new encrypted local vault and binds it as the gateway bucket `archive`. To expose a vault you already have, see [Buckets](/s3-gateway/buckets).

### Create a credential

```bash
vh s3-gateway creds create laptop --scope user-access --json
```

The output carries the access key (`VH...`) and the secret access key. The secret is shown only once, so copy it now. A `user_access` credential can do what your own Vaulthalla account can do; [Credentials And Scopes](/s3-gateway/credentials-and-scopes) covers keys limited to chosen vaults.

### Run a client command

```bash
aws configure set aws_access_key_id VH...
aws configure set aws_secret_access_key ...
aws configure set default.region us-east-1
aws configure set s3.addressing_style path

aws --endpoint-url http://127.0.0.1:39000 s3 cp ./file.txt s3://archive/file.txt
aws --endpoint-url http://127.0.0.1:39000 s3 ls s3://archive
```

`s3 ls` should list `file.txt`. [Clients](/s3-gateway/clients) has rclone, MinIO mc and the public HTTPS endpoint.

:::

If a request is refused, check these in order:

- `AccessDenied` on a credential that is not `user_access`: it needs a default vault role, and for `vault_allowlist` a selected vault ([Credentials And Scopes](/s3-gateway/credentials-and-scopes#scope-modes)).
- `AccessDenied` or `SlowDown` after the key worked before: a budget stopped it ([Cost Controls](/s3-gateway/cost-controls#denial-behavior)).
- The client cannot connect: run `vh s3-gateway status`, and for the HTTPS hostname see [Setup](/s3-gateway/setup#troubleshooting).

## Where To Go Next

:::cards{columns="3" cardTheme="muted"}

:::card[Setup]{href="/s3-gateway/setup" linkScope="title"}
Config keys, the direct listener, the managed Nginx S3 domain, CDN rules, and the web console and CLI workflows.
:::

:::card[Clients]{href="/s3-gateway/clients" linkScope="title"}
AWS CLI, rclone and MinIO mc commands for single files and directories, upload signing, and multipart behavior.
:::

:::card[Credentials And Scopes]{href="/s3-gateway/credentials-and-scopes" linkScope="title"}
Scope modes and what each allows, vault roles, path overrides, and which principal a key acts as.
:::

:::card[Buckets]{href="/s3-gateway/buckets" linkScope="title"}
Local buckets, binding existing vaults, remote-backed buckets, and upstream profiles for buckets that clients create.
:::

:::card[Cost Controls]{href="/s3-gateway/cost-controls" linkScope="title"}
Per-key and per-key/vault budgets, actual and synthetic usage accounting, and denial diagnostics.
:::

:::card[Semantics]{href="/s3-gateway/semantics" linkScope="title"}
Which S3 operations work, how LIST, GET, PUT and DELETE map to vault state, and what is not implemented.
:::

:::card[Validation]{href="/s3-gateway/validation" linkScope="title"}
Smoke and end-to-end checks for gateway changes.
:::

:::

## How It Fits

::docs-table[S3 gateway terms]{kind="terms"}
| Term | Meaning |
| --- | --- |
| Downstream S3 client | AWS CLI, rclone, MinIO mc, SDKs, or apps talking to Vaulthalla. |
| Gateway credential | Inbound S3 access key and secret issued by Vaulthalla for downstream clients. |
| Gateway bucket | S3 bucket name exposed by Vaulthalla and bound to a Vaulthalla vault. |
| Upstream S3/R2 bucket | External AWS S3, Cloudflare R2, or compatible bucket that Vaulthalla uses as storage for an S3/R2 vault. |
| Upstream provider credential | `vh api-key` credential used by Vaulthalla to talk to the upstream provider. Separate from gateway credentials. |

Local gateway buckets expose encrypted local vaults through S3. Remote-backed gateway buckets expose S3/R2 vaults to downstream clients, acting as a Vaulthalla-controlled proxy and cache surface over the vault's upstream bucket.

Gateway credentials are RBAC-native. A request is allowed only when the effective principal's normal Vaulthalla RBAC allows the action and the credential scope permits it. `user_access` uses principal RBAC only. `vault_allowlist` uses selected vaults plus a key-level default vault role, with optional per-vault exceptions. `global` covers gateway bucket bindings but still requires a key-level default vault role.

## Operation Model

- Buckets map to vaults, and object keys map to vault-relative paths.
- LIST is metadata-only: it does not decrypt bodies, compute plaintext ETags, refresh manifests, or call upstream S3/R2.
- For remote-backed gateway buckets, PUT and DELETE are local-first. The gateway changes Vaulthalla state immediately, and sync owns the eventual upstream provider side effects.
- GET can be served from local or cache files, or can download a remote-only object when the vault policy allows it.
- Gateway key and key/vault budgets can account for actual upstream use and, when enabled per credential, synthetic local and cache request usage.

## Endpoints

::docs-table[Gateway endpoints]{kind="generic"}
| Endpoint | Typical URL | Use |
| --- | --- | --- |
| Direct listener | `http://127.0.0.1:39000` | Local tools, development, private host access, and smoke validation. |
| Managed S3-domain endpoint | `https://s3.vaulthalla.example.com` | Public or LAN reverse-proxy access through managed Nginx. |

The managed S3-domain endpoint uses path-style public reverse-proxy mode. Clients should generally enable path-style addressing so requests sign and send ordinary S3 paths such as `/archive/reports/file.txt`.

:::related
- [S3 Gateway Administration](/admin/s3-gateway) The web console's S3 gateway page and the CLI management surface.
- [Vaults Exposed Through S3 Gateway](/vaults/s3-gateway) The vault mapping model without duplicating the gateway guide.
- [S3 And R2 Vaults](/vaults/s3-r2-vaults) Upstream provider storage that Vaulthalla uses as a vault backend.
- [vh s3-gateway](/cli/s3-gateway) Every gateway subcommand and option.
:::
