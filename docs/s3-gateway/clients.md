---
title: S3 Gateway Clients
description: Configure AWS CLI, rclone, and MinIO mc as downstream S3 clients for Vaulthalla S3 Gateway.
order: 20
status: published
tags:
  - s3-gateway
  - clients
  - aws-cli
  - rclone
  - minio
---

# S3 Gateway Clients

Any S3 client connects to the gateway with a [gateway credential](/s3-gateway/credentials-and-scopes), never an upstream provider credential. The examples use the bucket `archive`; create one first ([Buckets](/s3-gateway/buckets)) if you have not.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Connection Settings

Every client needs the same five values:

::docs-table[Client connection settings]{kind="generic"}
| Setting | Value |
| --- | --- |
| Endpoint | The direct listener `http://127.0.0.1:39000` (client on the Vaulthalla host), or the managed HTTPS hostname such as `https://s3.vaulthalla.example.com`. |
| Access key | The gateway credential's access key, which starts with `VH`. |
| Secret key | The secret shown once when the credential was created. |
| Region | `us-east-1`. A client may also send an [upstream profile](/s3-gateway/buckets#selecting-a-profile-per-request) name here. |
| Addressing | Path-style. `s3://archive/photos/image.jpg` becomes `/archive/photos/image.jpg` on the endpoint. |

Use the HTTPS hostname for anything that leaves the host. Plain HTTP sends requests in clear text, so keep it on loopback or a private network.

## AWS CLI

Configure the gateway key once:

```bash
aws configure set aws_access_key_id VH...
aws configure set aws_secret_access_key ...
aws configure set default.region us-east-1
aws configure set s3.addressing_style path
```

Set the endpoint in a variable, then copy any command below. Use the HTTPS hostname, or `http://127.0.0.1:39000` on the Vaulthalla host:

```bash
export VH_S3=https://s3.vaulthalla.example.com

aws --endpoint-url "$VH_S3" s3api list-buckets
aws --endpoint-url "$VH_S3" s3 cp ./file.txt s3://archive/file.txt
aws --endpoint-url "$VH_S3" s3 rm s3://archive/file.txt
```

Directory upload, download and delete:

```bash
aws --endpoint-url "$VH_S3" s3 sync ./photos s3://archive/photos
aws --endpoint-url "$VH_S3" s3 sync s3://archive/photos ./restored-photos
aws --endpoint-url "$VH_S3" s3 rm s3://archive/photos/old-prefix --recursive
```

## rclone

Add a remote to `rclone.conf`:

```ini
[vh-public]
type = s3
provider = Other
access_key_id = VH...
secret_access_key = ...
endpoint = https://s3.vaulthalla.example.com
force_path_style = true
region = us-east-1
acl = private
```

Directory upload, sync, download and delete:

```bash
rclone copy ./photos vh-public:archive/photos --progress
rclone sync ./backup vh-public:archive/backup --progress
rclone copy vh-public:archive/photos ./restored-photos --progress
rclone delete vh-public:archive/backup/old-prefix --rmdirs
```

`rclone copy` keeps destination objects that are not in the source. `rclone sync` makes the destination match the source, including deletes. For remote-backed gateway buckets, those deletes are local-first in Vaulthalla and upstream cleanup remains sync-owned.

## MinIO mc

Add an alias. Use `http://127.0.0.1:39000` instead of the hostname when the client runs on the Vaulthalla host and should bypass public Nginx:

```bash
mc alias set vh https://s3.vaulthalla.example.com VH... ...
```

Single objects and directories:

```bash
mc cp ./file.txt vh/archive/file.txt
mc ls vh/archive
mc rm vh/archive/file.txt

mc cp --recursive ./photos vh/archive/photos
mc cp --recursive vh/archive/photos ./restored-photos
mc rm --recursive --force vh/archive/photos/old-prefix
```

## SDKs And Other Tools

Any SDK or backup application that speaks S3 works with the same five [connection settings](#connection-settings). Set the endpoint override, the path-style option and the region, and give it the gateway key. Check operation support in [Semantics](/s3-gateway/semantics#supported-operations) first: versioning, lifecycle rules, ACLs and bucket policies are not implemented.

## Upload Signing Over HTTP and HTTPS

Clients choose how to sign an upload body, usually based on whether the connection is encrypted. You do not configure this: the gateway accepts each of these modes.

::docs-table[Upload signing modes]{kind="generic"}
| Client and connection | `x-amz-content-sha256` | What the gateway checks |
| --- | --- | --- |
| AWS CLI, boto3, rclone, mc over HTTPS | the body's SHA-256, `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` | The request signature, plus the body hash when one is sent. |
| mc and the AWS Java SDK over plain HTTP | `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (signed chunks) | The request signature, then every chunk's signature in order, ending with the final zero-length chunk. |
| AWS SDKs with signed trailing checksums | `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` | As above, plus the trailing checksum header's signature. |

Signed-chunk uploads arrive `aws-chunked` encoded. The gateway decodes the body as it arrives and verifies each chunk's signature against the previous one. Nothing is written to the bucket until the whole body has verified. If a chunk was altered, dropped, reordered or truncated, the upload fails and nothing is stored. When the request was overwriting an object, the existing object is left unchanged.

Because of the signed-chunk mode, `mc` works against the direct listener too (the second `cp` also sends a CRC32C checksum):

```bash
mc alias set vh-local http://127.0.0.1:39000 VH... ...
mc cp ./file.txt vh-local/archive/file.txt
mc cp --checksum CRC32C ./file.txt vh-local/archive/file.txt
```

Plain HTTP still sends the request in clear text, so keep it on loopback or a private network. Prefer the HTTPS endpoint everywhere else.

A failed signed-chunk upload answers with one of these:

::docs-table[Signed-chunk upload failures]{kind="errors"}
| S3 error | HTTP | When |
| --- | --- | --- |
| `SignatureDoesNotMatch` | 403 | A chunk or trailer signature does not match. |
| `IncompleteBody` | 400 | The body ends before the final chunk, or its length differs from `x-amz-decoded-content-length`. |
| `InvalidRequest` | 400 | Malformed chunk framing, a chunk larger than 16 MiB, or trailers that differ from `x-amz-trailer`. |
| `NotImplemented` | 501 | SigV4a streaming (`STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD`). |

## Multipart Uploads

Multipart uploads are supported for large object and directory workflows. Vaulthalla stores upload parts in Vaulthalla-owned hidden per-upload backing directories until the upload is completed, aborted, or expired by the configured retention window.

Behind Cloudflare, keep the client's part size under the plan's request body limit ([Setup](/s3-gateway/setup#behind-cloudflare-or-another-cdn)).

Multipart ETags use the S3-style form based on part MD5 digests and part count. They are client-visible gateway metadata and are not the same value as Vaulthalla's local encrypted content hash.

:::related
- [Setup](/s3-gateway/setup) Enable the gateway and publish the HTTPS hostname.
- [Credentials And Scopes](/s3-gateway/credentials-and-scopes) Create the key and limit what it can reach.
- [Semantics](/s3-gateway/semantics) Which S3 operations the gateway supports.
:::
