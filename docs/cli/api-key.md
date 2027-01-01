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

`vh api-key` stores the provider credentials that S3-compatible vaults use. Aliases include `vh aku` and `vh ak`.
Secrets are encrypted at rest and never printed back.

For AWS, sign in with IAM Roles Anywhere: Vaulthalla trades a certificate for credentials that expire within hours, and
no access key is stored. `vh aws setup` prints the AWS commands that create the three ARNs. See
[AWS With IAM Roles Anywhere](/vaults/aws-roles-anywhere).

```bash
vh api-key create archive --provider aws
```

Every other provider uses an access key and its secret key. The command asks for the secret key, without an echo. Cloudflare R2:

```bash
vh api-key create r2-main \
  --access <access-key> \
  --provider cloudflare-r2 \
  --endpoint https://<account-id>.r2.cloudflarestorage.com
```

Backblaze B2 example (the endpoint is the account's S3 endpoint, and the region the one it names):

```bash
vh api-key create b2-main \
  --access <keyID> \
  --provider backblaze-b2 \
  --endpoint https://s3.us-west-004.backblazeb2.com \
  --region us-west-004
```

The secret key is never an argument: that would leave it in the shell history and the process list. Without a terminal it is
the first line of standard input (`vh api-key create b2-main … < b2.secret`). See
[secrets on the command line](/cli#secrets).

A credential can also administer its account's buckets: see [vh upstream](/cli/upstream).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh api-key]{#vh-api-key-commands kind="commands" from="cli:api-key" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List all API keys in the system. |
| `create` | `<api_key_name>` | `new, add, mk` | write | Create a new API key for accessing S3 storage. |
| `update` | `<api_key>` | `set, edit` | write | Change an API key in place: its vaults stay bound to it. |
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
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh api-key create`

::usage[vh api-key create <api_key_name> --provider <provider> [options]]

Supported provider values include `aws`, `cloudflare-r2`, `wasabi`, `backblaze-b2`, `digitalocean`, `minio`, `ceph`,
`storj`, and `other`. A credential whose provider contradicts its endpoint (an AWS, Cloudflare R2 or Backblaze B2
endpoint saved under another provider) is refused.

In a terminal, an AWS key needs only `--provider aws`: the command asks for the region and bucket, prints a link that does
the AWS side, and waits for the code AWS shows. Anywhere else, get the code from [`vh aws setup`](/cli/aws#vh-aws-setup)
first and pass it as `--setup-code`, or pass `--trust-anchor`, `--profile` and `--role`. The endpoint and region follow the
trust anchor. Before the key is saved, Vaulthalla gets a session from AWS with it. Every other provider needs `--access` and
`--endpoint`, and the command asks for the secret key. AWS accepts those too, but an access key does not expire, and a key created that way shows a warning.

::docs-table[vh api-key create]{kind="options" from="cli:api-key create" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--provider` |  | `provider` |  | yes | S3 provider (provider options: [aws \| cloudflare-r2 \| wasabi \| backblaze-b2 \| digitalocean \| minio \| ceph \| storj \| other ]). |
| `--setup-code` |  | `code` |  | no | SetupCode AWS shows after `vh aws setup`, instead of the three ARNs. |
| `--trust-anchor` |  | `arn` |  | no | IAM Roles Anywhere trust anchor ARN (`vh aws setup` prints how to make one). |
| `--profile` |  | `arn` |  | no | IAM Roles Anywhere profile ARN. |
| `--role` |  | `arn` |  | no | ARN of the IAM role to use. |
| `--duration` |  | `seconds` |  | no | Session length in seconds, 900 to 43200 (default: the profile's own). |
| `--certificate` |  | `file` |  | no | PEM certificate file of your own PKI, instead of the certificates Vaulthalla issues. |
| `--private-key` |  | `file` |  | no | PEM private key file for `--certificate` (mode 0600). |
| `--chain` |  | `file` |  | no | PEM file with the intermediate certificates of `--certificate`. |
| `--access` |  | `accessKey` |  | no | Access key for the S3 provider (AWS: prefer IAM Roles Anywhere). |
| `--endpoint` | `--url` | `endpoint` |  | no | Endpoint URL of the S3 provider (required with an access key; Roles Anywhere uses the region's). |
| `--region` |  | `region` | `auto` | no | Region for the S3 provider. |
| `--secret` |  | `flag` |  | no | Ask for the access key's secret key; `--access` asks for it too. |

## `vh api-key update`

::usage[vh api-key update <api_key> [options]]

Changes a key in place: vaults that use it stay bound to it. The new credentials are checked first, including that they
can list every bucket a vault uses with the key. If a check fails, nothing changes.

The Roles Anywhere options turn an AWS access key into a Roles Anywhere key and delete its stored secret. `--access` with
`--secret`, which asks for the new secret key, turns it back. `--managed` returns from certificate files to the certificates Vaulthalla issues.

::docs-table[vh api-key update]{kind="options" from="cli:api-key update" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--setup-code` |  | `code` |  | SetupCode AWS shows after `vh aws setup`, instead of the three ARNs. |
| `--trust-anchor` |  | `arn` |  | IAM Roles Anywhere trust anchor ARN (`vh aws setup` prints how to make one). |
| `--profile` |  | `arn` |  | IAM Roles Anywhere profile ARN. |
| `--role` |  | `arn` |  | ARN of the IAM role to use. |
| `--duration` |  | `seconds` |  | Session length in seconds, 900 to 43200 (default: the profile's own). |
| `--certificate` |  | `file` |  | PEM certificate file of your own PKI, instead of the certificates Vaulthalla issues. |
| `--private-key` |  | `file` |  | PEM private key file for `--certificate` (mode 0600). |
| `--chain` |  | `file` |  | PEM file with the intermediate certificates of `--certificate`. |
| `--secret` |  | `flag` |  | Ask for a new secret key. |
| `--managed` |  | `flag` |  | Go back from certificate files to the certificates Vaulthalla issues. |
| `--access` |  | `accessKey` |  | Access key for the S3 provider (AWS: prefer IAM Roles Anywhere). |
| `--name` |  | `name` |  | New name. |
| `--provider` |  | `provider` |  | S3 provider. |
| `--endpoint` | `--url` | `endpoint` |  | Endpoint URL of the S3 provider (required with an access key; Roles Anywhere uses the region's). |
| `--region` |  | `region` |  | Region for the S3 provider. |

## `vh api-key delete`

::usage[vh api-key delete <api_key>]

## `vh api-key info`

::usage[vh api-key info <api_key>]
