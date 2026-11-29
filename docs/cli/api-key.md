---
title: vh api-key
navTitle: api-key
description: Reference for vh api-key - the provider credentials S3, R2 and B2 vaults use.
order: 115
status: published
tags:
  - cli
  - reference
---

# vh api-key

`vh api-key` stores the provider credentials that S3-compatible vaults use: an access key, its secret, the provider and
its endpoint. Aliases include `vh aku` and `vh ak`. Secrets are encrypted at rest and never printed back.

```bash
vh api-key create r2-main \
  --access <access-key> \
  --secret <secret-key> \
  --provider cloudflare-r2 \
  --endpoint https://<account-id>.r2.cloudflarestorage.com
```

Backblaze B2 example (the endpoint is the account's S3 endpoint, and the region the one it names):

```bash
vh api-key create b2-main \
  --access <keyID> \
  --secret <applicationKey> \
  --provider backblaze-b2 \
  --endpoint https://s3.us-west-004.backblazeb2.com \
  --region us-west-004
```

A credential can also administer its account's buckets: see [vh upstream](/cli/upstream).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh api-key]{#vh-api-key-commands kind="commands" from="cli:api-key" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all API keys in the system. |
| `create` | `<api_key_name>` | `new, add, mk` | write | Create a new API key for accessing S3 storage. |
| `delete` | `<api_key>` | `remove, del, rm` | destructive | Delete an existing API key by ID. |
| `info` | `<api_key>` | `show, get` | read | Display detailed information about an API key. |

## `vh api-key list`

::usage[vh api-key list [options]]

::docs-table[vh api-key list]{kind="options" from="cli:api-key list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |
| `--json` | `-j` | `flag` |  | Output the list in JSON format. |

## `vh api-key create`

::usage[vh api-key create <api_key_name> --access <accessKey> --secret <secret> --provider <provider> --endpoint <endpoint> [--region <region>]]

Supported provider values include `aws`, `cloudflare-r2`, `wasabi`, `backblaze-b2`, `digitalocean`, `minio`, `ceph`,
`storj`, and `other`. The endpoint is required. A credential whose provider contradicts its endpoint (an AWS,
Cloudflare R2 or Backblaze B2 endpoint saved under another provider) is refused.

::docs-table[vh api-key create]{kind="options" from="cli:api-key create" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--access` |  | `accessKey` |  | yes | Access key for the S3 provider. |
| `--secret` |  | `secret` |  | yes | Secret key for the S3 provider. |
| `--provider` |  | `provider` |  | yes | S3 provider (provider options: [aws \| cloudflare-r2 \| wasabi \| backblaze-b2 \| digitalocean \| minio \| ceph \| storj \| other ]). |
| `--endpoint` | `--url` | `endpoint` |  | yes | Custom endpoint URL for the S3 provider (currently required for all providers). |
| `--region` |  | `region` | `auto` | no | Region for the S3 provider. |

## `vh api-key delete`

::usage[vh api-key delete <api_key>]

## `vh api-key info`

::usage[vh api-key info <api_key>]
