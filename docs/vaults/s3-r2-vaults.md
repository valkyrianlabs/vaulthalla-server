---
title: S3 And R2 Vaults
description: Create and operate upstream-backed Vaulthalla vaults using AWS S3, Cloudflare R2, or compatible provider buckets.
order: 220
status: published
tags:
  - vaults
  - s3
  - r2
  - upstream-storage
---

# S3 And R2 Vaults

S3/R2 vaults use an upstream S3/R2 bucket as Vaulthalla storage. Vaulthalla connects to the external provider bucket with an upstream provider credential, stores or indexes file bodies according to the vault sync policy, and keeps local metadata in PostgreSQL.

:::callout[Upstream storage, not downstream client access]{variant="info"}
This page is about upstream S3/R2 storage: the external provider bucket Vaulthalla uses as a vault backend. If you want AWS CLI, rclone, MinIO mc, SDKs, or apps to talk to Vaulthalla using the S3 protocol, use the [S3 gateway](/s3-gateway) instead.
:::

:::toc[On this page]{depth="2" theme="compact"}
:::

## Quick Start

You need a bucket in AWS S3, Cloudflare R2 or another S3-compatible provider. To have Vaulthalla create the bucket instead, see [Managed Upstream Buckets](/vaults/upstream-buckets).

:::steps

### Save the provider credential

```bash
vh api-key create r2-main \
  --access <access-key> \
  --secret <secret-key> \
  --provider cloudflare-r2 \
  --endpoint https://<account-id>.r2.cloudflarestorage.com
```

Vaulthalla validates the credential when it is created. For AWS, use [IAM Roles Anywhere](/vaults/aws-roles-anywhere) instead of an access key; more in [Upstream Provider Credentials](#upstream-provider-credentials).

### Create the vault

```bash
vh vault create archive \
  --s3 \
  --api-key r2-main \
  --bucket vaulthalla-archive \
  --sync-strategy cache \
  --encrypt
```

### Check it

```bash
vh vault sync info archive
vh vault sync dry-run archive
```

`info` shows the sync policy and remote-index state; `dry-run` builds a plan from the local index only and prints the estimated request and traffic pressure. See [Sync](/vaults/sync#dry-run).

:::

Some providers answer `AccessDenied` to broad bucket-list checks even when the credential is valid for your bucket. Grant what [Minimum Upstream Bucket Permissions](#minimum-upstream-bucket-permissions) lists, then test with a dry-run.

## Upstream Provider Credentials

:::callout[Let Vaulthalla manage the bucket]{variant="info"}
With an AWS S3, Cloudflare R2 or Backblaze B2 credential, Vaulthalla can also create the bucket for you, adopt an
existing one, protect buckets it must never touch, and (AWS, R2) sync from provider events instead of scans. On
Backblaze B2, whose buckets always keep every version, it also sets how long old versions stay from the vault's
[recovery mode](/vaults/recovery#provider-versioning-on-backblaze-b2): a bucket it creates keeps only the latest one.
See [Managed Upstream Buckets](/vaults/upstream-buckets) and [Event-Driven Sync](/vaults/event-sync).
:::

Create an upstream provider credential before creating the vault. Cloudflare R2:

```bash
vh api-key create r2-main \
  --access <access-key> \
  --secret <secret-key> \
  --provider cloudflare-r2 \
  --endpoint https://<account-id>.r2.cloudflarestorage.com
```

AWS signs in with IAM Roles Anywhere: a certificate Vaulthalla manages is traded for temporary credentials, and no access
key is stored. This command asks for the region and bucket, prints a link that sets up AWS with everything filled in, and
waits for the code AWS shows:

```bash
vh api-key create aws-main --provider aws
```

See [AWS With IAM Roles Anywhere](/vaults/aws-roles-anywhere) for the whole procedure and for converting an existing
access key. An IAM user's access key still works (`--access`, `--secret`, `--endpoint https://s3.us-east-1.amazonaws.com
--region us-east-1`), but it never expires and is not recommended.

With an access key, the endpoint is required. The default region is `auto`, which is suitable for Cloudflare R2 and some compatible providers.

Vaulthalla validates credentials during API key creation. Some providers return `AccessDenied` for broad bucket-list checks even when the credentials are valid for the intended bucket, so bucket-specific permissions should still be tested with a vault dry-run.

## Minimum Upstream Bucket Permissions

Grant only the upstream bucket operations your sync policy needs. Typical S3/R2 vault operation may require:

- List bucket for reconcile and some remote-index refresh paths.
- Head/Get object for remote metadata and downloads.
- Put object for uploads and manifest publishes.
- Delete object when deletes are part of the sync policy.
- Copy object for provider-side copy paths where used.
- Restore object (`s3:RestoreObject` on AWS) when the vault uses an [archive tier](#archive-tiers).

Use request budgets and dry-runs before enabling broad remote operations on large upstream buckets.

## Create An Upstream-Backed Vault

```bash
vh vault create archive \
  --s3 \
  --api-key r2-main \
  --bucket vaulthalla-archive \
  --encrypt
```

The vault is a [hybrid](#hybrid-vaults) one: everything is stored on this server's disk and in the bucket, and you can choose
for each file and folder at its top to store it in the cloud only. Name another [strategy](#sync-strategies) to change that,
for example `--sync-strategy cache --on-sync-conflict keep_local`.

::docs-table[vh vault create options for S3/R2 vaults]{kind="options"}
| Option | Type | Default | Summary |
| --- | --- | --- | --- |
| `--api-key` | `name\|id` | | Upstream provider credential. |
| `--bucket` | `name` | | Upstream S3/R2 bucket name. |
| `--storage-tier`, `--storage-class` | `class` | | The storage class new files are uploaded with, such as `standard`, `glacier_ir`, `deep_archive` or `infrequent_access`. See [Storage tiers](#storage-tiers). |
| `--sync-strategy` | `hybrid\|cache\|sync\|mirror` | `vaults.s3.default_remote_sync_strategy` (`hybrid`; without upstream encryption `cache`) | How the vault and the bucket stay aligned. See [Sync strategies](#sync-strategies). |
| `--on-sync-conflict` | `keep_local\|keep_remote\|keep_newest\|ask` | `vaults.s3.default_remote_conflict_policy` (`ask`) | Not for `hybrid` and `mirror`, which go one way. Under `ask`, a file changed on both sides waits for `vh sync resolve` or the console; see [Sync](/vaults/sync#resolving-conflicts). |
| `--encrypt` | `flag` | | Encrypt upstream object bodies before upload. |
| `--no-encrypt` | `flag` | | Store upstream object bodies without Vaulthalla encryption. |
| `--interval` | `duration` | | Sync interval. |
| `--owner` | `user` | | Create for a specific owner where permitted. |

## Attaching A Bucket To A Local Vault

A vault created as a local vault can be given a bucket later. It stays the same vault: its ID, keys, permissions,
shares and files are kept, and it becomes an S3/R2 vault with [opaque storage](#upstream-encryption) in place.

```bash
vh vault remote attach finance --api-key r2-main --bucket finance-vault
vh vault remote status finance
```

Before anything is uploaded, Vaulthalla checks that the attach can succeed and refuses otherwise, with the vault
unchanged:

- **The bucket is empty and unused.** Every object version and delete marker counts, and no other vault may use the
  bucket with that API key. The bucket must not have a protection lock.
- **The bucket can hold the vault's manifest.** It is probed the way `vh vault storage probe` probes a vault's bucket
  ([Providers Without Conditional Writes](#providers-without-conditional-writes)).
- **The vault holds no content in the legacy format.** `vh vault format status <vault>` shows what is left; the
  background conversion finishes first.
- **The vault has recovery material that doesn't depend on this server:** a recovery recipient
  (`vh vault keys recipient add`, which also works on a local vault) or an export of the current key
  (`vh vault keys export`). See [Recovery Recipients](/vaults/secrets-and-key-export#recovery-recipients).
- **No key rotation or key salvage is running**, and this server holds every key version the vault's content uses.

The upload then runs in the background and continues after a restart. The vault stays local and in use the whole
time: files that change while they are uploaded are sent again (up to `vaults.remote_attach.max_passes` times, see
[Configuration](/reference/configuration#remote-attach)). Every object is verified, a sample is read back and
decrypted, and the vault's encrypted manifest is published and read back from the bucket. Only then does the vault
switch to its bucket, in one step. It starts with the configured sync strategy for new vaults (`hybrid` unless
changed) and every file still on disk, so nothing is downloaded, and anything that changed at the last moment uploads with its first sync pass.

`vh vault remote status <vault>` shows the state, the progress (files and bytes sent, the current rate and the time
left when known), the cost estimate and the last error. The cost is checked against the
[price budget](/cost-control/price-budgets) before the upload starts; when the provider can't be priced, start the attach
with `--accept-unpriced`.

If something fails before the switch, the vault is still a local vault and nothing of it changed. Run the same
command again, with the same API key and bucket, to resume; what was already uploaded and verified is kept. To give
up instead:

```bash
vh vault remote abort finance --confirm finance
```

An abort deletes what the attach uploaded, each object by the version the attach recorded, and frees the bucket. It
never deletes anything the attach didn't write. An attach can't be aborted once the vault has switched to its bucket.

What to know:

- A key rotation asked for during an attach waits and starts when the attach has ended.
- Snapshots and local versions taken before the attach stay local recovery points. The bucket's own history starts
  with the attach.
- A vault's recovery recipients carry over: their key envelopes are copied into the bucket before the switch.
- An S3 gateway bucket bound to the vault keeps working and serves the vault as a cached remote from then on.
- Attaching a bucket is decided by a person: it isn't available to agents.
- The web console has the same flow under **Vault › Settings › Bucket**: choose a credential and an empty bucket,
  follow the progress, and abort or resume from there.

## Detaching A Bucket From A Vault

An S3/R2 vault can be made a local vault again, keeping a full copy on this server. It stays the same vault: its ID,
keys, permissions, shares and files are kept.

```bash
vh vault remote detach finance --confirm finance
vh vault remote status finance
```

The detach checks first and refuses otherwise, with the vault unchanged: no attach, bucket layout migration, key
rotation or key salvage may be running, the vault holds no content in the legacy format, this server holds every key
version its files use, event-driven sync is off, and no sync conflict is open (resolve them first, so no version in
the bucket is left undecided). A vault with [several buckets](#several-buckets-for-one-vault) first
[gives up all but one](#taking-a-bucket-away).

Then, in the background and while the vault stays an S3 vault that syncs as before:

- every file without a copy on this server is fetched from the bucket (each fetch is checked against the
  [price budget](/cost-control/price-budgets)),
- every local copy is authenticated against the generation the catalog records, and
- every recovery envelope of the vault's recovery recipients is copied from the bucket into the server's database,
  where a local vault keeps them. A detach never leaves one behind: if an envelope can't be read from the bucket, the
  detach stops and the vault stays an S3 vault.

Files that change meanwhile are checked again. Only when everything is held and verified does the vault switch, in one
step, to a local vault. **The bucket and every object in it are left as they are**: a detach never writes to or
deletes from the bucket. Deleting the bucket, if you want to, is a separate step.

If something fails before the switch, the vault is still an S3 vault. Run the same command again to resume, or abort
it with `vh vault remote abort finance --confirm finance`; the files fetched so far stay on this server as cached
copies.

What to know:

- Earlier versions whose contents only the bucket holds (released from this server once the provider kept them) stay
  in the bucket's history and can't be restored from this server afterwards. Trashed files without a local copy stay
  in the bucket too: restore them from the [trash](/vaults/trash) first. `vh vault remote status` counts both before the switch.
- Provider versioning as the vault's recovery mode becomes local snapshots; queued uploads of earlier versions are
  dropped (the versions stay local recovery points).
- An S3 gateway bucket bound to the vault serves it as a local bucket from then on.
- Detaching is decided by a person: it isn't available to agents. The web console offers it under **Vault › Settings
  › Bucket**, with a step-up confirmation.

## Several Buckets For One Vault

A vault that has a bucket can keep a full copy of its files in further ones, up to four in all: for example Backblaze B2
beside AWS. The buckets are equal. Every file goes to each of them, encrypted once, and any one of them alone is enough to
recover the vault. Reads that this server can't serve from its own disk go to the bucket whose provider charges least for
a download, and to the next one when that fails.

```bash
vh vault remote add finance --api-key b2-main --bucket finance-b2         # what it would send and cost
vh vault remote add finance --api-key b2-main --bucket finance-b2 --yes   # do it
vh vault remote list finance
```

The first command changes nothing. It shows how many files and bytes would be uploaded from this server's disk, how many
have to be downloaded from a bucket the vault already has first, and list prices for both.

:::callout[Adding a bucket later costs more]{variant="warning"}
Files that are still on this server's disk cost only their upload. Files that aren't are downloaded from the first bucket,
which its provider bills as egress, and files in an archive storage tier have to be [restored](#storage-tiers) before they
can be copied at all. Every bucket's provider also bills its own storage every month.
:::

With `--yes` the vault's ordinary sync fills the bucket in the background while the vault stays in use. `list` shows it as
`filling` until every file is there and was checked, then as `active`. Files archived in the first bucket keep it filling
until you restore them. No storage tier is set unless you name one with `--storage-tier`.

In the web console, open **Vault › Settings › Bucket** and choose **Add a bucket…**. Pick a provider credential and an empty
bucket. The console shows the same estimate and warnings first, and nothing is sent until you choose **Add bucket** and
confirm that it's you. The panel then lists every bucket: what it holds, its access, its last sync and what went wrong.

If you use a recovery kit, [refresh it](/vaults/secrets-and-key-export#pin-the-vault-in-the-kit) once the bucket is filled.

:::callout[Deleted files on Backblaze B2]{variant="warning"}
A Backblaze bucket hides deleted files instead of removing them, and keeps billing them. For a bucket added this way
Vaulthalla doesn't set the lifecycle rule that removes them, so set it once in the Backblaze console, under the bucket's
lifecycle settings: prefix `o/`, delete 1 day after hiding (`daysFromHidingToDeleting`), nothing for hiding by age. Never
use a rule that also covers `.vaulthalla/` or the whole bucket: the vault's encrypted index depends on
[older versions there](#providers-without-conditional-writes).
:::

What can be done with each bucket:

```bash
vh vault remote set finance b2 --read-rank 0     # read from it first; auto: by price
vh vault remote set finance b2 --pause           # and --resume
vh vault remote set finance aws --tier glacier_ir
vh vault sync finance --remote b2
```

- A bucket is named by its remote's name, its ID or the bucket's name. Commands that act on one bucket refuse a vault
  with several until you name one with `--remote`, and list the names.
- A paused bucket gets no request at all. What should be uploaded or deleted there waits, trashed files stay in the trash
  until it has deleted them too, and `vh status` reports the server as degraded. `--resume` catches up. A large file that
  was on its way is sent again from the start.
- [Storage tiers](#storage-tiers) apply to the bucket whose provider has them, so `vh fs tier` needs no `--remote` on a
  vault with AWS and B2. A file archived in AWS stays readable from B2, and `vh fs restore` says so instead of asking AWS
  for a restore; `--remote aws` asks for it anyway.
- Deleting a file deletes it from every bucket. A second bucket is no protection against that:
  [snapshots](/vaults/recovery) are.

In the web console, each bucket under **Vault › Settings › Buckets** has **Sync now**, **Pause** or **Resume**, and
**Settings** for its storage tier and which bucket is read first. Tiers by folder are set with `vh fs tier`, and a bucket's
[access](#remote-access) with `vh vault remote access`: the console shows the access and who limited it.

### Taking A Bucket Away

A bucket you no longer want, or added by mistake, is taken out of the vault with:

```bash
vh vault remote remove finance b2                      # what it would mean
vh vault remote remove finance b2 --confirm finance    # do it
vh vault remote status finance
```

The first command changes nothing. It shows what only this bucket holds and whether anything is in the way. With
`--confirm` nothing more is uploaded or deleted there, this server checks its own copy of every file that no other bucket
has yet, and then forgets the bucket, in the background. **The bucket and everything in it are left as they are**: nothing
is written or deleted there. It keeps costing storage until you empty it at its provider.

It works whether the bucket is still filling, active, paused, limited in its [access](#remote-access) or out of reach, and
for the first bucket as well as for a later one. It is refused:

- while a file, a file in the [trash](/vaults/trash) or an earlier version has its only copy in that bucket. Wait until
  the others have it, restore the files from the trash or delete them for good, or add `--fetch-first`: such files are downloaded to this server's disk first, which the provider bills as egress and
  which is checked against the [price budget](/cost-control/price-budgets);
- when files that aren't on this server's disk would be left only in archived copies, so that opening one would need a
  restore first. `--archived-ok` accepts that;
- for the last bucket: [detach it](#detaching-a-bucket-from-a-vault) instead.

In the web console, choose **Remove…** on the bucket under **Vault › Settings › Buckets**. It shows the same report, offers
both choices where they help, and asks for the vault's name. Its progress is shown there too, with **Keep the bucket…** to
stop it and **Resume** if it failed.

If it fails, the vault keeps the bucket and syncs with it as before. Run the command again to resume, or stop it with
`vh vault remote abort finance --confirm finance`. A large upload that was on its way when you confirmed is taken back, so
its parts aren't billed. If you use a recovery kit, [refresh it](/vaults/secrets-and-key-export#pin-the-vault-in-the-kit)
afterwards.

The bucket can't be connected to the vault again later, only an empty one can.

### Recovering From One Of Several Buckets

[`vh vault recover`](/vaults/secrets-and-key-export#restore-a-vault-from-its-bucket) works from any one of the buckets, and
the others aren't needed. Each bucket has its own encrypted index of what it holds. The vault comes back as it was when that
bucket's index was last published, and the command says when that was: use the bucket that was up to date. Files that are
archived in the bucket come back as archived files.

A recovery kit holds the index position of each bucket the vault had when you last
[pinned the vault in it](/vaults/secrets-and-key-export#pin-the-vault-in-the-kit), and a restore compares the bucket it reads
from with that bucket's position. So it notices when someone put any of them back to an older state. A bucket the kit doesn't
know, because you added it later or copied the files there yourself, is restored too, but the report says "freshness
unverified": nothing shows whether its state is the latest. The same goes for a bucket that you now reach under another
address, for example through a proxy.

A kit made by an older version has one position that doesn't say which bucket it is of. If it is another bucket's, the restore
may refuse yours as a rollback or a contradiction (`rollback`, `fork`) although nothing is wrong. Check that you
name the bucket you mean, then pass `--accept-rollback`. Pin the vault in the kit again while the server is still running, and
this doesn't happen.

The recovered vault has the one bucket it was recovered from. The other buckets still hold the vault too, and connecting
them again isn't possible yet: `vh vault remote add` refuses them and changes nothing there. Add an empty bucket if you want
a second copy now.

### Rotating The Key Of A Vault With Several Buckets

[Rotating a vault's key](/vaults/encryption#per-vault-keys) encrypts every file again under a new key, so every bucket gets
every file once more. For a vault with several buckets the command first only reports:

```bash
vh vault keys rotate finance          # what it would send, download and replace, and what that costs
vh vault keys rotate finance --yes    # start
```

The report shows for each bucket what is uploaded, what is downloaded because it isn't on this server's disk (the provider
bills that as egress), and which archived objects are replaced. AWS bills an archived object for a minimum time (180 days in
Deep Archive), even when it is replaced sooner.

The rotation then runs in the vault's ordinary syncs:

- One bucket takes a file's new version first, and the others follow in their own syncs. Until then they keep the version
  they have, and any one bucket alone is still enough to recover the vault.
- A file that isn't on this server's disk is downloaded to it from a bucket that can be read, one file at a time, and
  removed again afterwards. The disk needs room for the file twice.
- **The old key stays in use until no bucket needs it any more.** A bucket that is paused, limited in its
  [access](#remote-access) or still filling keeps the rotation open. Resume it, or
  [take it away](#taking-a-bucket-away); the rotation ends with one of the next syncs.
  `vh vault remote list finance` shows what each bucket still lacks, and the server's log names what the rotation waits for.
- A file that is archived in every bucket that has it keeps its old key until you
  [restore it](#restoring-archived-files). One that can also be read from another bucket is rotated from there.

While a rotation runs, no bucket can be added and no second rotation started. Pausing a bucket or taking one away works as
usual. [Export the keys](/vaults/secrets-and-key-export) again once a rotation has started: until the buckets are through
with it, the export carries the old key too.

### What A Vault Needs, And What It Can't Do Yet

The vault must be encrypted with opaque object names, and be this server's alone: no replicas, no event-driven sync, no read
grants, no provider versioning as its recovery mode, and not in managed storage. A `mirror` vault must not be
[waiting for you](/vaults/sync#a-mirror-that-waits-for-you). The new bucket must be empty and used by no other vault.

A vault with several buckets can't, for now:

- have its keys [salvaged](/vaults/secrets-and-key-export#salvage-unverified-keys);
- change a bucket's API key or name;
- turn on what is listed above;
- be deleted together with several buckets. Deleting the vault works and leaves every bucket as it is. To empty one with
  it, take the others away first.

Add a second bucket only if you can do without these, or take it away again when you need one of them. Adding, changing and
removing buckets is decided by a person: it isn't available to agents, and over the web API adding or removing one needs a
step-up confirmation.

## Remote Access

An S3/R2 vault's access to its bucket can be limited, for example while the provider is in maintenance or while an
account can't take new writes:

```bash
vh vault remote access finance --set read-only --reason "provider maintenance"
vh vault remote access finance --set none
vh vault remote access finance --set full
```

::docs-table[Remote access levels]{kind="terms"}
| Access | What the vault does |
| --- | --- |
| `full` | Everything, as usual. |
| `read-only` | Files are read and fetched from the bucket as before, but nothing is uploaded, deleted or published there. The vault's sync passes are skipped (recorded as `skipped: remote read-only`); changes made on this server are kept and go up with the first pass once access is full again. A key rotation waits. |
| `none` | No request goes to the bucket at all. Files with a copy on this server keep working; files without one can't be opened (`remote_unavailable`). |

`vh vault remote status <vault>` shows the vault's access, why and who set it; `vh status` and the health page show
a read-only or unavailable remote as degraded. Setting it needs the same permissions as attaching a bucket, and it
isn't available to agents. A vault keeps its access across restarts. Detaching a read-only vault works (a detach only
reads the bucket), and the setting goes with the vault's bucket. On a vault with several buckets each has its own access:
name one with `--remote <remote>`, or set them together with `--all`.

## Upstream Encryption

New S3/R2 vaults should normally use upstream encryption. With it enabled, a new vault uses **opaque storage** (`opaque_v1`): each file is one encrypted object named by a random id, with no metadata headers, and names, folders and history live in an encrypted manifest in the same bucket (`.vaulthalla/`). Your storage provider only ever sees encrypted, opaquely named objects. It can't see your file names, folders or contents. It can see how many objects you store, their sizes and when they change ([what remains visible](/vaults/encryption#what-opaque-storage-still-reveals)).

- The vault's keys stay on your server. For recovery that doesn't depend on this server, create a recovery kit and enroll it on the vault (`vh vault keys recipient add`): every key version is then wrapped to it in the vault's own bucket, and `vh vault recover` can rebuild the vault from the bucket and the kit on another server. A vault with neither a recipient nor a current key export shows as degraded (`recovery_material_missing`). See [Recovery Recipients](/vaults/secrets-and-key-export#recovery-recipients).
- Don't delete or edit objects under `o/` or `.vaulthalla/` in the bucket yourself, and keep provider versioning on if you can: an older manifest the provider kept is what a restore falls back to when the newest one is damaged.
- Vaults created before release 1.22 keep the earlier `path_v0` layout, where each object is named after the file's path and carries encryption metadata: file and folder names are visible to your storage provider. They stay that way until you migrate them with `vh vault migrate-layout <vault>`, which re-seals every object and version under opaque ids and deletes the old path-named objects only after a waiting period and your confirmation ([Migrating A Vault To Opaque Storage](/vaults/encryption#migrating-a-vault-to-opaque-storage)).

With `--no-encrypt`, object payloads written upstream are plaintext from Vaulthalla's perspective. This can be useful for interoperability, but it changes the risk model. See [Encryption](/vaults/encryption) before disabling upstream encryption.

When changing encryption behavior on an existing upstream bucket, Vaulthalla may require explicit waivers:

```bash
vh vault update archive --no-encrypt --accept-decryption-waiver
vh vault update archive --encrypt --accept-overwrite-waiver
```

Read the prompt and understand whether existing objects will remain as-is, be overwritten, or need a planned migration.

## Providers Without Conditional Writes

Some writes must never overwrite another writer's object: the encrypted manifest's root, its segments, recovery
envelopes and the file index. Vaulthalla sends those with conditional headers (`If-None-Match`, `If-Match`), which AWS
S3 and Cloudflare R2 honour. Some S3-compatible providers don't: **Backblaze B2 answers them with `501 NotImplemented`**.

Vaulthalla therefore probes each bucket once, when a vault is created on it or moved to it (an older vault is probed
on its first use), and records what it supports:

```bash
vh vault storage probe <vault>
```

The probe writes a few bytes under `.vaulthalla/probe/` (about ten requests) and deletes exactly the versions it
wrote. It reports whether conditional writes are honoured, rejected or silently ignored, whether the bucket keeps object
versions, and whether a read pinned to an ETag (`If-Match` on GET) is honoured.

On a bucket without conditional writes that keeps object versions (Backblaze B2, whose buckets keep every version by
default), the probe reports `version_log`:

::docs-table[Vaults on a bucket without conditional writes]{kind="generic"}
| Vault | What happens |
| --- | --- |
| Without upstream encryption (`--no-encrypt`) | Works. Its index is written without conditions; one server writes it, and only its current version is ever read (so a whole-bucket history rule is safe for it). |
| Encrypting, created before release 1.22 (`path_v0`) | Works, as before: its index is written without conditions. It can be moved to opaque storage there (`vh vault migrate-layout`). |
| Encrypting, opaque storage (`opaque_v1`) | Works. The encrypted manifest's root is written as a new version of `.vaulthalla/root` on each publish, and the server lists the root's versions once to confirm its own version is the one that counts. Restarts, `vh vault recover`, recovery recipients and key rotation work as on any other bucket. |

What changes for an opaque vault on such a bucket:

- **One request more per publish:** a pass that changes the vault costs one version listing of `.vaulthalla/root` on
  top of the changed manifest segments and the root (Backblaze bills listings as class C transactions). A pass that
  changes nothing still costs one HEAD.
- **Keep every version under `.vaulthalla/`.** The server deletes the root versions it no longer needs itself (it keeps
  the current root, its two predecessors and a week of history) and every version of a manifest segment once no
  recent root uses it. Don't set a lifecycle rule that removes old versions under `.vaulthalla/` (in Backblaze, "Keep
  only the last version of the file" on the whole bucket, or any rule with `daysFromHidingToDeleting` whose prefix
  reaches `.vaulthalla/`): it could remove the current root while a stray version from a crashed write sits above it,
  and the vault then refuses its manifest (`fork`) instead of reading the wrong one; when it removes an older version
  between roots, the server reads the newest root and reports a gap in the manifest's history. The rule Vaulthalla
  itself sets on a Backblaze B2 bucket for the vault's [recovery mode](/vaults/recovery#provider-versioning-on-backblaze-b2)
  covers only `o/` (the files) for these vaults, and `vh vault recovery status --refresh` warns about any other rule
  that reaches `.vaulthalla/`.
- **One server per vault.** A vault restored elsewhere with `vh vault recover` takes the vault over: the old server,
  if it still runs, stops publishing the vault's manifest and alerts its operators (`manifest_superseded`).
- **New alerts** raise operator notifications, and the vault's sync stalls until someone looks (table below). A publish
  whose own root version doesn't appear in the listing within about 15 seconds stays pending (`listing_lag` in the
  stall reason) and the next pass completes it.

::docs-table[Manifest alerts on a bucket without conditional writes]{kind="errors"}
| Code | Meaning |
| --- | --- |
| `manifest_order_violation` | The provider listed the root's versions in a different order than before, so the server can no longer tell which root counts. |
| `manifest_superseded` | Another server took the vault over with `vh vault recover`; this one stops publishing the manifest. |
| `manifest_publish_mode_mismatch` | Another server published the vault's root in the other mode. |

A bucket that neither honours conditional writes nor keeps versions is `insufficient`: creating an encrypting vault on
it is refused (`bucket_capability_insufficient`), as are moving one there and a layout migration onto it. An existing
opaque vault there keeps uploading files, but its sync stops with `manifest_publish_unsupported` and `vh status` lists
it as degraded. Turn versioning on for the bucket, then run `vh vault storage probe <vault>`.

If a bucket that was probed as supporting conditional writes later refuses one (the endpoint, a proxy in front of
it or the provider changed), Vaulthalla never falls back to writing without the condition: the vault's sync stops with
`bucket_capability_changed`, the operators are notified once, and it stays stopped until you check the endpoint and
run `vh vault storage probe <vault>` again. Changing a credential's provider or endpoint (`vh api-key update`) makes
every vault using it probe again.

## Sync Strategies

::docs-table[Sync strategies at a glance]{kind="terms"}
| Strategy | Meaning |
| --- | --- |
| `hybrid` | Each file and folder at the top of the vault is stored on this server's disk and in the bucket, or in the cloud only, [as you choose](#hybrid-vaults). [One way](/vaults/sync#vaults-that-go-one-way). The default for new vaults. |
| `cache` | The bucket has every file, and this server's disk what was used here. Bodies are fetched as needed, and can be [freed again](#what-stays-on-this-servers-disk). |
| `sync` | Two-way synchronization between local and remote state. |
| `mirror` | Every file is on this server, and the bucket is a copy of it, [one way](/vaults/sync#vaults-that-go-one-way). What somebody else changes in the bucket is put back. |

These are the S3/R2 sync strategies, set per vault. See [Sync](/vaults/sync#sync-strategies) before enabling one on an existing upstream bucket.

## Hybrid Vaults

In a hybrid vault you choose for each file and folder **at the top of the vault** where it is stored:

- **Store on disk**: on this server and in the bucket. Everything starts like this.
- **Store in cloud**: in the bucket only. Once the bucket is proven to have a file, its copy leaves this server's disk.

Everything in a folder is stored as the folder is, and the folder keeps its choice when it is renamed. So one vault can hold the
photos you want at hand and the films that only take up room.

```bash
vh fs store finance                       # how everything at the top is stored
vh fs store finance /archive cloud        # what storing it in the cloud means, and what it costs to read it back
vh fs store finance /archive cloud --yes  # do it
vh fs store finance /archive disk --yes   # download it again, and keep it here
vh fs store finance / cloud --yes         # what is added at the top from now on is stored in the cloud
```

In the web console and in Vaulthalla Desktop, open the menu of a file or folder at the top of the vault. A cloud beside the name
means that it is stored in the cloud.

- **Files leave by themselves.** What you put into a cloud folder is uploaded, and leaves this disk once every bucket of the
  vault is proven to have it, by the [checks below](#what-goes-and-what-never-does), while later files are still being uploaded.
- **What you open stays a while.** Opening a file that isn't here downloads all of it, which the provider bills. It then stays
  for a day after its last use, or for a week when it had to be restored from an archive.
- **Archived files are asked about.** If the bucket archives the files, opening one takes a restore that lasts hours and is
  billed. The console and Desktop say so before you confirm, and `vh` asks for `--archived-ok`. Who agreed and when is kept with
  the choice. If the tier becomes an archive later, files stay here until somebody agrees: [health](/admin/health) says so.
- **Moving between folders.** What you move into a cloud folder leaves the disk like anything else there. What you move out of
  one isn't downloaded: it shows a cloud until somebody opens it, or you choose **Store on disk** for its new folder. What you
  move to the top of the vault stays stored as it was.
- **Previews are made first.** Posters, photo details and thumbnails are made before a file goes, as they are never made from
  a file that isn't here. They are kept in the preview cache: one that was dropped there is missing until the file is opened.

This server alone decides what is in the bucket of a hybrid vault, so there are no sync conflicts. See
[Vaults That Go One Way](/vaults/sync#vaults-that-go-one-way). If the only copy of a file is gone from the bucket or was
replaced by another program, the file can't be read any more. Vaulthalla removes nothing then: the file stays listed, health
reports an error, and `vh fs store <vault> /` names it. The server notices in the first sync after the bucket was listed
(`vh vault sync reconcile`), when the bucket's [events](/vaults/event-sync) say so, or when somebody opens the file.

A hybrid vault needs [upstream encryption](#upstream-encryption) and a bucket that no other server writes to. Nothing can be
stored in the cloud only while the vault has local versioning, or a linked server mirrors it or holds an opaque copy of it.
A snapshot of a folder leaves out files that aren't on this server and names them. A snapshot of the file itself downloads it.

### Making An Existing Vault Hybrid

```bash
vh vault sync hybrid finance        # what would be stored where, and what ends
vh vault sync hybrid finance --yes  # do it
```

In the console it is **Change to hybrid** on the vault's **Sync & cost** tab. The change moves no file, in either direction.

- **From `mirror` or `sync`**: everything is stored on disk, as it was.
- **From `cache`**: you see for each file and folder at the top how much of it is here. What has nothing here is proposed as
  stored in the cloud, everything else as stored on disk. A file of the latter that isn't here stays in the bucket until
  somebody opens it. **Keep on server** settings below the top level and the limit for this server's disk end, and are listed first.
- The conflict policy ends. Open conflicts have to be decided before.

Back to `mirror` or `sync` (`vh vault sync set <vault> --sync-strategy mirror`) needs every file on this server's disk. If some
aren't, the change is refused and names the folders, the size, the cost of downloading them and the room there is. Back to
`cache` is always possible; what was stored on disk is then kept on this server.

## What Stays On This Server's Disk

This is about vaults with the sync strategy `cache`. In a [hybrid](#hybrid-vaults) vault you choose by folder, and with `mirror`
and `sync` every file stays here.

A file that was written or opened here stays on this server's disk, and nothing removes it by itself. When the vault grows larger
than the disk, you can free files that are safely in its buckets, by hand or with a limit, and choose what always stays. All of
this is off until you use it.

A freed file is still in the vault. It is listed with its name and size, and can be renamed, moved, shared and deleted as
before. Only its content is no longer on this disk, and opening it downloads it again from a bucket.

```bash
vh fs free finance /tapes               # what would go, what stays and why
vh fs free finance /tapes --yes         # free it
vh fs keep set finance /tapes/family    # this folder always stays
vh fs keep show finance /               # what is kept, and how much is on the disk
vh fs ls finance /tapes                 # the ON DISK column: yes, kept or no
```

In the web console, open the item's menu in the file browser, or select several items and choose **On server**. The menu has:

- **Keep on server** shows what has to be downloaded for it, from which bucket and at what price, and whether it fits. It
  sets nothing until you confirm. **Stop keeping on server** takes that back and deletes nothing.
- **Free server space** is done once. It shows what can go, what stays and why, and frees it when you confirm.

A cloud beside a name means that the file is in the buckets only, a disk that it is kept on this server. The details of a
file show what each bucket has of it. These actions need the permission to change the vault, and downloading also needs the
one to start a sync.

Freeing and downloading go on in the background, so you can close the window. A vault does one such thing at a time,
whether it was started in the console or with `vh`. The vault's **Settings**, under **Space on this server**, show how far
it is and can stop it after the file it is at. If the server restarts meanwhile, what was done stays done; start it again
for the rest.

### What Goes, And What Never Does

In a cache vault and in a hybrid one, a copy is deleted only when this server has just proven that every bucket of the vault can
give the file back. If anything
is unknown, out of reach or under way, the file stays. In particular these stay:

- files you keep or store on disk, and files that are open or still being written;
- files that a bucket doesn't have yet in their current state, or that its encrypted index doesn't name yet;
- every file while one of the buckets is still filling, paused, limited in its [access](#remote-access) or being added or
  removed, and while the vault's key is being rotated;
- files whose copies in the buckets are all in an archive tier. Opening one would need a restore that takes hours and is
  billed. `vh fs free <vault> <path> --archived-ok --yes --confirm <vault>` frees them for the path you name, after showing
  the wait and the cost. By itself the server frees them only in a hybrid vault, when somebody agreed to it for the folder;
- files a snapshot on this server shares: deleting them would free nothing;
- files whose object in the bucket is gone or was replaced by another program, and files whose copy here is damaged. The
  server's log names them.

Most buckets give a checksum of each object, which is compared with the file here. Where a bucket gives none, the object has
to be downloaded once as proof. `vh fs free` says how much that would be and does it with `--yes`; the limit never downloads
anything.

Vaults with [local versioning](/vaults/recovery) keep everything here, since an earlier version is taken from this disk when
a file is overwritten. So do vaults that another server mirrors or holds as an opaque copy, and vaults whose bucket has the
files under their own names.

### Files That Always Stay

`vh fs keep set` keeps a file or a folder, with everything that is added to it later. The nearest setting counts, so one
folder inside a kept folder can be let go with `--off`. A setting stays with its file or folder when that is renamed or
moved. If files have to be downloaded for it, the command first shows how much, what it costs and whether it fits, and does
it with `--yes`. Archived files are listed and never restored for you.

A file that is kept but was freed earlier, for example moved into a kept folder, isn't downloaded in the background.
`vh fs keep show` shows that not everything is here, and `vh fs keep set … --yes` again downloads it.

### A Limit For This Server's Disk

```bash
vh vault update finance --local-limit 700G
vh vault update finance --local-limit off
```

In the web console the limit is in the vault's **Settings** under **Space on this server**, with how much of the vault is on
this disk now and what came of the last check.

While the vault takes more than its limit on this disk, its sync frees the files that were used longest ago, by the same
rules as above. This happens in the background after a sync, so the vault can be over its limit for a while, and a write or
a download never waits for it or fails because of it.

If the files that must stay take more than the limit, nothing further is freed. `vh status` and [health](/admin/health) then
say that the limit isn't met, and `vh fs free <vault> /` lists what stays and why. No file is at risk then.

The limit counts the files of the vault, not its snapshots or previews. It is about this server's disk only: the vault's
`--quota` is separate.

### What Opening A Freed File Means

- **It is downloaded whole first.** The content can only be checked as a whole, so opening a freed 20 GB video downloads
  20 GB before the first second plays, from a mount as well as from the web console, a share or the S3 gateway. The
  provider bills the download, and the vault's [price budget](/cost-control/price-budgets) can refuse it. The web console says
  so while you wait, and asks first when the file is larger than 100 MB.
- **Zips and share links wait for it too.** Nothing is sent while the server downloads a freed file, and a proxy in front may
  give up on such a silent answer. The Nginx site that `sudo vh setup nginx` writes waits up to an hour on `/download`. Sites
  made before this version give up after a minute: see
  [Downloads Of Freed Files Break Off](/troubleshooting/general-troubleshooting#downloads-of-freed-files-break-off).
  For large files, keep the folder on the server first.
- **It needs room.** If the disk is too full, opening it fails with an error that says so, and nothing is lost.
- **Anything that reads every file downloads every file.** A backup program, a virus scanner or `grep -r` on the mount would
  bring the whole vault back to the disk and to the bill. Leave the mount out of such programs, or set a
  [price budget](/cost-control/price-budgets) as a brake.
- Previews that exist already keep working. The server makes no new video posters and photo details from freed files until
  they have been opened.
- Without its buckets the server can't open a freed file. Taking a bucket away is refused while it has the only copy of
  one, and [detaching the vault](#detaching-a-bucket-from-a-vault) downloads all of them first.

## Storage Tiers

A vault's storage tier is the provider storage class its files are uploaded with. Set it with `--storage-tier` on
`vh vault create`, `vh vault update` or `vh vault remote attach`, or in the web console. Without one, the provider's
default applies.

::docs-table[AWS S3 storage tiers]{kind="generic"}
| Tier | AWS storage class | Reading a file | Billed for at least | Also billed |
| --- | --- | --- | --- | --- |
| `standard` | S3 Standard | At once | | |
| `standard_ia` | S3 Standard-IA | At once | 30 days, 128 KB per file | Retrieval per GB |
| `onezone_ia` | S3 One Zone-IA: one Availability Zone, lost if that zone is | At once | 30 days, 128 KB per file | Retrieval per GB |
| `intelligent_tiering` | S3 Intelligent-Tiering | At once, unless the bucket has its optional archive access tiers turned on | | Monitoring for each file of 128 KB or more |
| `glacier_ir` | S3 Glacier Instant Retrieval | At once | 90 days, 128 KB per file | Retrieval per GB |
| `glacier` | S3 Glacier Flexible Retrieval | After a restore: 3 to 5 hours, or 5 to 12 with bulk retrieval | 90 days | The restore, and 40 KB of metadata per file |
| `deep_archive` | S3 Glacier Deep Archive | After a restore: up to 12 hours, or up to 48 with bulk retrieval | 180 days | The restore, and 40 KB of metadata per file |

Cloudflare R2 has `standard` and `infrequent_access`; both are read at once. Other providers have one tier, so there is
nothing to choose. The numbers are AWS's published ones; check
[its storage class page](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html) for changes.

- **A change applies to files uploaded from then on.** Files already in the bucket keep the class they were uploaded
  with, until [`vh fs tier apply`](/cli/fs#vh-fs-tier-apply) rewrites them.
- **Replacing, deleting or re-encrypting a file early costs money.** A file removed before its minimum duration is billed
  for the rest of it, and every new version starts a new one. The cold tiers suit files that are written once.
- **Only file contents take the tier.** Everything Vaulthalla needs to open and sync the vault (its index or encrypted
  manifest and its key envelopes, all under `.vaulthalla/`) is always written in the bucket's default class, so the
  vault opens at once whatever its tier.
- **Don't add your own lifecycle rules that move the whole bucket to an archive class,** and don't turn on
  Intelligent-Tiering's archive access tiers for `.vaulthalla/`: they would archive those objects too, and the vault
  couldn't be opened until you restored them.

### Storage Tiers By Directory

A directory can have a storage tier of its own, for one vault that holds both an archive and files in daily use:

```bash
vh fs tier set media /tapes deep_archive   # what is added to /tapes from now on
vh fs tier show media /tapes/1987.mkv      # the tier there, who sets it, and the class the file has now
vh fs tier clear media /tapes              # take the vault's tier again
```

A file takes the tier of the nearest directory above it that has one, else the vault's. This works for every S3 vault
whose provider has storage tiers, with either storage layout. What to know:

- **Only new content takes it.** To bring files that are already stored to their directory's tier, run
  [`vh fs tier apply`](/cli/fs#vh-fs-tier-apply). It shows the count, the size and any early-deletion charge first.
- **The tier belongs to the directory, not to its name.** It stays when the directory is renamed or moved, and is gone
  when the directory is deleted. A copy of the directory, or a new one of the same name, starts without a tier.
- **Moving a file doesn't change its storage class** in a vault with opaque storage (the default for encrypted vaults):
  its object stays as it is, and `vh fs tier show` says when that differs from the new directory's tier. In a vault whose
  objects are named by path, moving a file writes a new object under the new name, which takes the tier there; the old
  one is deleted, with the early-deletion charge its class has.
- **One archive directory counts for the whole vault** where Vaulthalla proves its uploads by reading them back. Moving
  the vault to opaque storage then proves them by checksum only, and stops on a bucket without MD5 ETags until the
  directory's tier is changed.
- **Price estimates assume the dearest tier in use** for every upload, since a plan doesn't say which directory each file
  is in. If one of those tiers has [no price](#prices-of-the-colder-tiers), the cost of any upload in the vault is
  unknown, and a price budget in `enforce` mode refuses it.
- **An API key of another provider** is refused for the vault while a directory uses a tier that provider doesn't have.

::docs-table[Where a directory's tier goes with the vault]{kind="generic"}
| What you do | The directories' tiers |
| --- | --- |
| [Attach a bucket](#attaching-a-bucket-to-a-local-vault) | A local vault has none. Everything is uploaded in the tier chosen for the attach; set the directories' afterwards. |
| [Detach the bucket](#detaching-a-bucket-from-a-vault) | Removed. They are named by the provider and mean nothing to the next one. |
| Restore a file from a recovery point | The restored file is new content: it takes the tier its directory has now. A deleted directory that comes back has none. |
| Recover the vault from its bucket on another server | Not carried: the bucket doesn't hold them. Set them again. Files keep the storage class they have. |
| Mirror the vault to another server | Not carried. They are set on the server that holds the bucket, and can't be changed on a mirrored copy. |
| Several servers on one bucket (`vh vault join`) | Each server has its own. Set the same ones on each. |

### Archive Tiers

`glacier` and `deep_archive` are for large files you keep and hardly ever read, such as video captures or old backups:

```bash
vh vault create tapes --s3 --api-key aws-main --bucket vh-tapes --storage-tier deep_archive
```

A file stays readable as long as this server still holds its local copy. Once the bucket has the only copy, it is
archived: you can see and list it, but not read it until the provider has restored it, which takes hours and costs
money. Vaulthalla never requests a restore by itself. Until then:

::docs-table[What an archived file does]{kind="generic"}
| Where | What happens |
| --- | --- |
| Web console, share links | The download or preview is refused: the file is archived and must be restored first (`409 content_archived`). A folder download that holds an archived file is refused before it starts. |
| Direct download links | A plain page says the file is archived and that the link works again after a restore. |
| `vh fs get` | Fails and names the storage class. |
| Mounted vault | Opening or copying the file fails with "No data available" (`ENODATA`). |
| S3 gateway | `403 InvalidObjectState`, as AWS answers. |
| AI agents | `fs_read` and the other file tools answer that the content is unavailable, without naming the storage class. |
| Sync | The download is skipped and counted; the rest of the pass goes on. Uploads and deletes work as usual. |
| Sync conflicts | Keeping the local version works. Keeping or comparing the remote one needs a restore. |
| Key rotation | The file keeps its old key version, and the vault keeps that key, until the file is restored. |
| Snapshots, copies to another server | The file is skipped or reported as unavailable; nothing is stored for it. |
| Moving a vault off its bucket (`vh vault remote detach`) | It stops at the first archived file: restore everything first. |

### Restoring Archived Files

[`vh fs restore`](/cli/fs#vh-fs-restore) asks the provider to make files readable again. Without `--yes` it only shows
what it would request:

```bash
vh fs restore tapes /1987
```

```text
/1987:
  archived in DEEP_ARCHIVE: 12 files (48.2 GiB)
A restore would send 12 requests now and retrieve 48.2 GiB in total with the standard retrieval tier.
  DEEP_ARCHIVE files are readable after up to 12 hours, for 7 days.
The provider bills each request, the data retrieved and, until it expires, the readable copy at the S3 Standard rate.
The cost is unknown: Vaulthalla has no prices for restores.
Nothing was requested. Add --yes to request it.
```

```bash
vh fs restore tapes /1987 --tier bulk --days 14 --yes   # request it, slower and cheaper, readable for 14 days
vh fs restore tapes /1987                               # later: how far the provider is
```

Restored files are read like any other until the copy expires; reading one also caches it on this server. The bucket's
credential needs `s3:RestoreObject`. The web console shows archived files but can't request a restore yet.

An earlier version of an archived file can't be restored from Vaulthalla's [recovery points](/vaults/recovery): bring it
back with the provider's own tools.

### Prices Of The Colder Tiers

The price catalog has AWS prices for `standard` and `standard_ia` only. For every other AWS tier the cost is reported as
unknown, never as zero. Uploads go on, except where a [price budget](/cost-control/price-budgets) in `enforce` mode
applies: it refuses what it can't price. Use `report` or `warn` for such a vault, and
[request budgets](/cost-control/request-budgets) for a hard limit.

## Vault Web Console Settings

The Vaults page exposes the same major upstream S3/R2 settings:

- Upstream provider API key and upstream bucket.
- Storage tier.
- Sync strategy and conflict policy.
- Sync interval.
- Upstream encryption.
- Request budget preset or custom limits.
- Maximum remote-index age.
- Sync enabled state.

The vault's **Settings** also list its [buckets](#several-buckets-for-one-vault): add one, change, pause or remove it, and
follow what each still lacks. Sync settings apply to every bucket.

Use the web console for interactive setup and `vh vault sync info <vault>` for a scriptable view of the resulting policy.

## Upstream Versus Downstream S3

::docs-table[Upstream S3/R2 vault versus downstream S3 gateway]{kind="generic"}
| Concept | Upstream S3/R2 vault | Downstream S3 gateway |
| --- | --- | --- |
| Who connects? | Vaulthalla -> provider | S3 client -> Vaulthalla |
| Credential type | `vh api-key` upstream provider credential | `vh s3-gateway creds` inbound gateway credential |
| Bucket meaning | External AWS/R2 bucket | Vaulthalla gateway bucket bound to a vault |
| Encryption | Upstream object encryption setting | Client-visible S3 protocol; Vaulthalla storage encryption still applies |
| Sync | Controls provider side effects | Gateway mutates Vaulthalla; sync owns upstream side effects |

Use an upstream S3/R2 vault when Vaulthalla should store vault data in AWS S3, Cloudflare R2, or another compatible provider. Use the S3 gateway when downstream clients should access Vaulthalla through the S3 protocol.

## Expose This Vault Through S3 Gateway

To let downstream S3 clients access an S3/R2 vault through Vaulthalla, bind the vault as a remote-backed gateway bucket:

```bash
vh s3-gateway bucket bind archive --vault archive --mode remote_cache
```

See [S3 Gateway Buckets](/s3-gateway/buckets) for local and remote-backed gateway bucket setup.
