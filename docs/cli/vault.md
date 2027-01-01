---
title: vh vault
navTitle: vault
description: Reference for vh vault - create, update, delete and restore vaults, their roles, keys, sync, recovery settings, remotes, format and read grants.
order: 120
status: published
tags:
  - cli
  - reference
---

# vh vault

`vh vault` manages vaults: local ones and S3/R2 ones backed by a bucket, with their role assignments, encryption keys,
sync settings and recovery settings. Aliases include `vh v`; `vh vaults` lists them. Most commands take a vault by
name or id; a name owned by another user needs `--owner`.

```bash
vh vault create docs --local --desc "Team documents" --quota 50GB --on-sync-conflict keep_both
vh vault create archive --s3 --api-key r2-main --bucket vaulthalla-archive --encrypt
vh vault update archive --sync-strategy mirror --interval 15m
vh vault info archive
```

Replicated vaults (`vh vault join`, `vh vault leave`, `vh vault replica remove`) are experimental, need
`sync.replicas.experimental: true` and are not covered here; mirroring between linked servers is
[vh mirror](/cli/mirror).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Commands

::docs-table[vh vault]{#vh-vault-commands kind="commands" from="cli:vault" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the vaults your admin role lets you view (--accessible: every vault you can reach). |
| `create` | `<vault>` | `new, add, mk` | write | Create a new vault. |
| `delete` | `<vault>` | `remove, del, rm` | destructive | Delete a vault. |
| `restore` | `<vault>` | `undelete` | write | Restore a deleted vault, exactly as it was, while it is pending deletion (until vaults.retention_window ends and its purge starts). |
| `recover` |  |  | destructive | Rebuild a vault on this instance from its bucket and your recovery material, after the server, database or TPM that held it are gone (an opaque_v1 vault; design: spec 03 §6). |
| `deleted` |  | `trash` | read | List deleted vaults: pending (restorable), being purged, and purged ones whose encryption key is still kept. |
| `info` | `<vault>` | `show, get` | read | Display detailed information about a vault. |
| `update` | `<vault>` | `set, modify, edit` | write | Update properties of an existing vault. |
| `role` |  | `r` |  | Manage vault role assignments and permission overrides. |
| `key` |  | `keys, k` |  | Manage encryption keys for vaults. |
| `format` |  |  |  | Inspect the at-rest format of vault content (legacy GCM or VHF1). |
| `migrate-layout` | `<vault>` |  | destructive | Move an encrypting S3 or R2 vault from path-named objects (path_v0) to opaque objects (opaque_v1), whose keys, requests and metadata name no file. |
| `storage` |  |  |  | What the vault's bucket supports (conditional writes, object versions). |
| `remote` |  |  |  | Attach an S3 or R2 bucket to an existing local vault, or detach it again. |
| `sync` | `<vault>` | `s` |  | Manage vault synchronization settings and operations. |
| `recovery` |  |  |  | File recovery settings of a vault: local snapshots, local versioning and provider versioning (AWS S3, Backblaze B2) with its cost disclosure. |
| `read-grant` |  | `read-grants` |  | Vault read grants: read-only S3 gateway and upstream credentials for a vault, handed to a backup orchestrator only as an OpenPGP message encrypted to a pinned recipient. |
| `identity` |  |  |  | The vault's identity check: a person proves again who they are before its contents open. |
| `opaque` |  |  |  | Opaque vaults: vaults this server hosts as ciphertext only, for a key owner elsewhere. |

## `vh vault list`

::usage[vh vault list [options]]

`vh vaults` lists the vaults your admin role lets you view. `vault list --accessible` lists every vault you can reach
and how: as its owner, through a vault role assigned to you or to one of your groups, through your admin role, or as a
super admin. Each row says whether you can browse the vault's files and whether you can manage its settings, decided
by the same permission checks that apply when you open it. An account whose only access is owning a vault or holding
a vault role sees nothing in `vh vaults`, and those vaults here. Owning a vault opens nothing by itself: without a
vault role or an admin role that grants it, its row shows neither browse nor manage. `--accessible` takes no filters
or paging.

```bash
vh vaults --s3 --limit 5
vh vault list --accessible --json
```

::docs-table[vh vault list]{kind="options" from="cli:vault list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--limit` | `-n` | `limit` |  | Limit the number of vaults displayed. |
| `--page` | `-p` | `page` |  | Specify the page number when using --limit for pagination. |
| `--sort` |  | `field` |  | Sort by this field. |
| `--direction` |  | `asc\|desc` |  | Sort direction: asc or desc. |
| `--filter` |  | `text` |  | Only show entries matching this text. |
| `--local` |  | `flag` |  | Show only local vaults. |
| `--s3` |  | `flag` |  | Show only S3-backed vaults. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--accessible` |  | `flag` |  | Every vault you can reach (as owner, through a vault role of yours or a group's, or your admin role) with what you can do there: browse (open its files) and manage (its settings). Takes no filters or paging. |

## `vh vault create`

::usage[vh vault create <vault> --local | --s3 [options]]

A vault is `--local` or `--s3`. S3/R2 vaults name the credential (`--api-key`) and the bucket; with a credential that
has provider administration enabled ([vh upstream](/cli/upstream)) they can also create the bucket or adopt an
existing one:

```bash
vh vault create media --s3 --api-key aws-admin --bucket-mode create --generate-bucket --region us-east-2
vh vault create media --s3 --api-key b2-admin --bucket-mode create --bucket acme-media-vault
vh vault create archive --s3 --api-key b2-admin --bucket legacy-photos --bucket-mode adopt
```

`--bucket-mode` is `existing` (bind `--bucket` as named), `create` or `adopt`. With `create`, `--region` takes an AWS
region or an R2 location hint; Backblaze B2 buckets are always created in the key's own region. B2 bucket names have 6
to 63 characters, can't start with `b2-`, and are shared by every Backblaze account: a name someone else holds is
refused as taken. `--events` and `--abort-multipart-days` are for AWS S3 and Cloudflare R2.

Without `--sync-strategy` or `--on-sync-conflict`, a new S3/R2 vault takes `vaults.s3.default_remote_sync_strategy`
and `vaults.s3.default_remote_conflict_policy` from [config.yaml](/reference/configuration#vault-defaults). Unless that was
changed, the vault is [hybrid](/vaults/s3-r2-vaults#hybrid-vaults) and stores everything on this server's disk and in the bucket;
with `--no-encrypt` it gets the strategy `cache`. `--sync-strategy cache` makes a vault like the ones before version 1.44.
`--on-sync-conflict` has different values for local and S3 vaults, listed under each group below.

While this server has no [pricing source](/reference/configuration#pricing-source) chosen, an S3 vault created on a terminal by a super admin asks for one (Full Sovereignty is the default answer); `--pricing-source sovereign|cloud-fallback` answers in advance. Without a terminal nothing is asked and nothing is blocked.

::docs-table[vh vault create]{kind="options" from="cli:vault create" complete}
| Option | Aliases | Type | Default | Required | Group | Summary | fact |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `--local` | `--s3` | `flag` |  | yes |  | Type of vault to create. |  |
| `--description` | `--desc, -d` | `description` |  | no |  | Description of the vault. |  |
| `--quota` | `-q` | `size\|unlimited` |  | no |  | Storage quota (e.g. 10GB, 500MB). Use 'unlimited' to remove quota. |  |
| `--interval` | `--sync-interval` | `interval` |  | no |  | Sync interval in seconds (default 5m). |  |
| `--owner` | `-o` | `id\|name` |  | no |  | User ID or username of the vault owner (required if using name). |  |
| `--interactive` | `-i` | `flag` |  | no |  | Run in interactive mode, prompting for missing information. |  |
| `--on-sync-conflict` (Local vaults) | `--conflict` | `overwrite\|keep_both\|ask` | `overwrite` | no | Local Vault Options | Conflict resolution strategy for local vaults. | `--on-sync-conflict (Local Vault Options)` |
| `--bucket-mode` |  | `existing\|create\|adopt` | `existing` | no | S3 Bucket Provisioning (administrative keys) | existing (bind --bucket as named), create (a new managed bucket; never takes over an existing one) or adopt (associate an existing bucket after a read-only admission check). |  |
| `--region` |  | `region` |  | no | S3 Bucket Provisioning (administrative keys) | With --bucket-mode create: AWS region or R2 location hint (wnam, enam, weur, eeur, apac, oc). Backblaze B2 buckets are always created in the key's own region. |  |
| `--events-prefix` |  | `prefix` |  | no | S3 Bucket Provisioning (administrative keys) | With --events: only keys with this prefix. |  |
| `--abort-multipart-days` |  | `n` |  | no | S3 Bucket Provisioning (administrative keys) | With --bucket-mode create\|adopt: abort incomplete multipart uploads after N days. |  |
| `--generate-bucket` |  | `flag` |  | no | S3 Bucket Provisioning (administrative keys) | With --bucket-mode create: pick an available bucket name. |  |
| `--events` |  | `flag` |  | no | S3 Bucket Provisioning (administrative keys) | With --bucket-mode create\|adopt: turn on event-driven sync for the bucket. |  |
| `--yes` |  | `flag` |  | no | S3 Bucket Provisioning (administrative keys) | With --bucket-mode adopt: accept the admission report without being asked. |  |
| `--on-sync-conflict` (S3 vaults) | `--conflict` | `auto\|keep_local\|keep_remote\|ask` |  | no | S3 Vault Options | Conflict resolution strategy for S3 vaults (new vaults default to vaults.s3.default_remote_conflict_policy in config.yaml): what happens to a file that changed here and in the bucket. auto: the newer one wins, formerly keep_newest. It applies to buckets whose files have readable names; in an encrypted one nobody changes a file by hand, and hybrid has no such setting. | `--on-sync-conflict (S3 Vault Options)` |
| `--api-key` |  | `name\|id` |  | no | S3 Vault Options | Name or ID of the API key to access the S3 bucket. |  |
| `--bucket` |  | `name` |  | no | S3 Vault Options | Name of the S3 bucket. |  |
| `--storage-tier` | `--storage-class` | `tier` |  | no | S3 Vault Options | Storage tier for files uploaded from now on ('none' or 'default' clears it), such as `glacier_ir` or `deep_archive`. Files in `glacier` and `deep_archive` need a paid restore before they can be read. See [Storage tiers](/vaults/s3-r2-vaults#storage-tiers). |  |
| `--sync-strategy` | `--strategy` | `hybrid\|cache\|mirror` |  | no | S3 Vault Options | Sync strategy for S3 vaults. hybrid: each file and folder at the top is stored on disk or in the cloud (vh fs store); new vaults are hybrid unless config.yaml says otherwise (vaults.s3.default_remote_sync_strategy), and cache without upstream encryption. mirror: every file is on this server and in the bucket; formerly also called sync, which is still accepted. |  |
| `--encrypt` |  | `flag` | yes | no | S3 Vault Options | Enable upstream encryption for S3 vaults. This is the default. |  |
| `--no-encrypt` |  | `flag` |  | no | S3 Vault Options | Disable upstream encryption for S3 vaults. |  |
| `--accept-overwrite-waiver` |  | `flag` |  | no | S3 Vault Options | Acknowledge the risks of enabling encryption on an upstream s3 bucket with existing files. |  |
| `--accept-decryption-waiver` |  | `flag` |  | no | S3 Vault Options | Acknowledge the risks of disabling encryption on an upstream s3 bucket with existing encrypted files. |  |
| `--pricing-source` |  | `policy` |  | no | S3 Vault Options | Where this server may get storage prices from, while not chosen yet: sovereign (Full Sovereignty, the default answer when asked) or cloud-fallback (Sovereignty with Cloud Fallback). Super admins. |  |

## `vh vault delete`

::usage[vh vault delete <vault> [options]]

`vault delete` schedules the deletion: the vault disappears at once and `vault restore` brings it back until
`vaults.retention_window` ends (default `1d`); then its data is purged. `--now` purges right away and needs `--yes` (or
a typed confirmation in a terminal). For S3 vaults, `--delete-upstream` also deletes the bucket's objects at purge
time; the default keeps them, and keeping encrypted objects whose key was never exported needs `--accept-key-loss`. In
a terminal, without `--yes`, the command asks instead. See [Deleting And Restoring Vaults](/vaults/deleting-vaults).

A vault with opaque copies on linked servers needs `--remove-copies` or `--keep-copies` (refused with
`opaque_copy_choice_required`, naming the copies, otherwise). Nothing happens to the copies until the purge, and `vault
restore` leaves them as they were. At the purge, `--remove-copies` ends each copy and the servers that hold them delete
it; `--keep-copies` leaves them where they are, no longer published to, so the vault can still be recovered from one
with `vh vault recover --from-copy` (and `vh mirror opaque end` ends one later). On a vault already deleted, either flag
alone changes the choice. An opaque copy held on this server for another server is not deleted with this command:
`vh mirror opaque remove` does that.

::docs-table[vh vault delete]{kind="options" from="cli:vault delete" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--mirror-copy` |  | `remove\|leave` |  | A vault this server mirrors to a linked server: what happens to its copy there. remove: the mirror removes it (unless it keeps the vaults this server removes); leave: it keeps it, orphaned. Required for a mirrored vault; applied when the vault is purged (the mirror is read-only until then, and follows again if the vault is restored). On a deleted vault it changes the choice. |
| `--now` |  | `flag` |  | Purge the vault's data right away instead of after vaults.retention_window. Asks once more (--yes confirms). On a vault already pending deletion, purges it now. The encryption key is still kept for the full key retention window. |
| `--delete-upstream` |  | `flag` |  | S3 vaults: also delete every object in the bucket when the vault is purged. |
| `--keep-upstream` |  | `flag` |  | S3 vaults: keep the bucket's objects (the default without a terminal). |
| `--yes` |  | `flag` |  | Don't ask: delete with the given flags (also confirms --now). |
| `--accept-key-loss` |  | `flag` |  | Delete an S3 vault whose encrypted objects stay in the bucket although its key was never exported. Without the key that data can never be decrypted again: export it first (vh vault keys export). |
| `--remove-copies` |  | `flag` |  | A vault with opaque copies on linked servers: each copy is removed there when the vault is purged. Required (or --keep-copies) for such a vault; nothing happens to the copies until the purge, and a restore leaves them as they were. On a deleted vault it changes the choice. |
| `--keep-copies` |  | `flag` |  | A vault with opaque copies on linked servers: the copies stay where they are after the purge, and the vault can be recovered from one with vh vault recover --from-copy (nothing is published to them any more; vh mirror opaque end ends one later). Required (or --remove-copies) for such a vault. On a deleted vault it changes the choice. |

## `vh vault restore`

::usage[vh vault restore <vault> [--owner id|name]]

::docs-table[vh vault restore]{kind="options" from="cli:vault restore" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh vault recover`

::usage[vh vault recover [options]]

Rebuilds an `opaque_v1` S3 vault on this server from its bucket and your recovery kit (or a key export) after the
original server is gone. `--dry-run` writes nothing. See
[Restore A Vault From Its Bucket](/vaults/secrets-and-key-export#restore-a-vault-from-its-bucket).

```bash
vh vault recover --api-key <name-or-id> --bucket <bucket> --kit <kit> [--export <keys>] [--into <name>] [--dry-run]
```

It can also rebuild a vault from its opaque copy instead of a bucket: `--from-copy <link>` reads the copy over the
link to the server that holds it (while this server is still the copy's key owner), and `--from-dump <archive>` reads a
`vh vault opaque dump` made on that server and carried here by hand, with no link needed. The vault comes back as a
local vault on this server, with the same recovery kit or key export as for a bucket. Every file of the chosen manifest
generation (`--generation`, the copy's head by default) is downloaded and authenticated before anything is written; a
generation whose content the copy does not hold is refused with the files it lacks, never restored with empty files.
Over the link, a copy that serves a generation older than the one this server committed there, or a different chain, is
refused. From a dump, or once this server has lost its records, nothing can tell a copy that serves an older generation
it still keeps from its latest one, and the report says the freshness is unverified. Version history is not part of a
copy.

```bash
vh vault recover --from-copy <link> --kit <kit> [--generation <n>] [--into <name>] [--dry-run]
vh vault recover --from-dump <archive> --kit <kit> [--generation <n>] [--into <name>] [--dry-run]
```

On the server that holds a kept copy, `--from-held <copy>` claims it in place, with no dump to carry: `<copy>` is the
opaque vault's number there, as `vh vault opaque list` shows it. Only a copy whose link has ended can be claimed (its
owner ended it keeping the copy, or the two servers were unlinked); a copy still in use by its owner is refused with
`opaque_copy_in_use`, and one being dumped with `opaque_vault_busy`. The same recovery runs, reading the copy straight
from this server's store, and the freshness is unverified as for a dump. Once the vault is written the opaque copy is
gone; a claim that fails at any point leaves the copy exactly as it was, to claim again, dump or remove. Super admins
only, never an agent. A claim makes this server hold the vault's keys: you give them to it with the claim.

```bash
vh vault recover --from-held <copy> --kit <kit> [--generation <n>] [--into <name>] [--dry-run]
```

An orphaned copy a linked server holds (its link ended, kept there closed) is claimed over the link with
`--from-orphan <server>:<copy>`, the copy's number as [`vh mirror opaque orphans <server>`](/cli/mirror#vh-mirror-opaque-orphans)
lists it. That server shows and serves its orphans only to a server it lets share vaults with it. This server proves the
vault's key with claim tokens derived from the key export (`--export`, which must hold the key version current when the
copy's link ended) or, with the recovery kit alone, taken from the copy's claim envelopes: the token the key owner
wrapped to the vault's recovery recipients, which the holding server hands out before any proof (and nothing else) and
only a recipient's kit opens. A copy holding no claim envelope (published by a release without them, or while the vault
had no recovery recipient), or a holding server without them, is refused for a kit alone (`opaque_claim_key_missing`; a
key export still works); a kit none of the envelopes is addressed to is refused before anything is presented
(`opaque_claim_kit_mismatch`). Tokens and envelopes are bound to the holding server's identity key as its orphan
listing states it, used only when this server pinned that key for it (`opaque_claim_key_unpinned` before anything is
presented otherwise), so they are of no use at another server holding a copy of the vault and envelopes copied from one
don't open. The holding server compares the tokens with the copy's claim verifier,
learns only whether they match, and then serves the copy to this server for the restore, read-only; the same recovery
runs as for `--from-copy`, with freshness unverified as for a dump, and the copy stays there as it was. Refusals:
`opaque_orphans_not_shared`, `opaque_claim_refused` (nothing released), `opaque_claim_cooling_down` (5 wrong attempts at
a copy or 10 by this server within an hour, then 15 minutes), `opaque_claim_unverifiable` (a copy published before claim
verifiers: claim it in place there or ask for a dump), `opaque_copy_being_claimed`. Super admins only, never an agent.

```bash
vh vault recover --from-orphan <server>:<copy> --kit <kit> [--export <export>] [--generation <n>] [--into <name>] [--dry-run]
```

With `--keep-copy` the holding server stays the restored vault's opaque copy: once the vault is written, this server
presents the claim token again in the same claim and the holding server re-binds the copy to it (it records this
server as the copy's key owner, opens it and links it, in one step), and this server links it from the generation it
restored and publishes to it from there, so the next delivery sends only what changed. The report's `kept` says
`linked`, `pending` (the answer went missing: settled with the holder once the link is up) or `not_kept` with why; a
failure at any point leaves the orphan as it was or the copy linked on both sides. Refused before anything is written
for a salvage (`opaque_keep_copy_salvage`: offer the vault afresh instead), a `--generation` other than the head
(`opaque_keep_copy_not_head`), an opaque copy of the vault with that server already here (`opaque_already_held`) and a
holding server without it (`opaque_not_supported`).

```bash
vh vault recover --from-orphan <server>:<copy> --kit <kit> --keep-copy
```

The offline tool `vh-recovery` creates and maintains the kit on your own computer:

```bash
vh-recovery kit create --output kit.json
vh-recovery kit public-key kit.json
vh-recovery kit add-vault kit.json --status status.json
vh-recovery kit show kit.json
```

::docs-table[vh vault recover]{kind="options" from="cli:vault recover" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--api-key` |  | `name\|id` |  | Name or ID of the API key that reaches the bucket (required unless --from-cloud restores a vault kept in managed storage, or the source is an opaque copy). |
| `--bucket` |  | `name` |  | The bucket holding the vault (with --api-key). |
| `--kit` | `--recovery-kit` | `path` |  | The recovery kit (vh-recovery kit create): its seed unwraps the vault's key envelopes and its pinned attestation keys anchor them. Read on your side; - for standard input. |
| `--export` | `--key-file` | `path` |  | A key export (vh vault keys export, or a Vaulthalla Desktop backup): its keys, and the attestation public keys it carries as anchors. Read on your side. |
| `--into` | `--name` | `name` |  | The restored vault's name (default: the name in the manifest). |
| `--vault-uid` |  | `uid` |  | Which vault of the bucket (its uid; default: the kit's). |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--confirm-name` |  | `name` |  | The vault's name, confirming a salvage without a terminal. |
| `--from-copy` |  | `link` |  | Instead of a bucket: the vault's opaque copy, read over the link (the copy's id or uid, as `vh mirror opaque list` shows it). |
| `--from-dump` |  | `archive` |  | Instead of a bucket: a dump of the vault's opaque copy (`vh vault opaque dump` on the server holding it). Read on your side and streamed. |
| `--from-held` |  | `copy` |  | Instead of a bucket: claim a kept opaque copy this server holds (its opaque vault number, as `vh vault opaque list` shows it); its link must have ended. |
| `--from-orphan` |  | `orphan` |  | Instead of a bucket: claim an orphaned opaque copy a linked server holds, over the link (<server>:<copy>, as `vh mirror opaque orphans <server>` lists it); proves the vault's key with the recovery kit (the copy's claim envelopes) or a key export (--export). |
| `--generation` |  | `number` |  | With an opaque copy: the manifest generation to restore (default: the copy's head, always whole). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--dry-run` |  | `flag` |  | Read the bucket and report what a restore would do; write nothing. |
| `--accept-rollback` |  | `flag` |  | Restore a manifest older than the kit's checkpoint (a possible rollback), or one that contradicts a checkpoint which doesn't say which bucket it is of. |
| `--salvage` |  | `flag` |  | Versions that can't be proven: re-encrypt what their keys decrypt under a fresh key; never store the supplied keys. |
| `--from-cloud` |  | `flag` |  | Instead of --kit or --export: have the keys relayed through a linked Vaulthalla Cloud account, which is not yet available (needs --vault-uid and a terminal). |
| `--keep-copy` |  | `flag` |  | With --from-orphan: keep the copy on that server as this vault's opaque copy (it is re-bound to this server; the next delivery sends only what changed). Not with a salvage or --generation other than the head. |

## `vh vault deleted`

::usage[vh vault deleted [--json]]

Lists pending, purging and purged vaults whose key is still kept.

::docs-table[vh vault deleted]{kind="options" from="cli:vault deleted" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh vault info`

::usage[vh vault info <vault> [--owner id|name]]

::docs-table[vh vault info]{kind="options" from="cli:vault info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

## `vh vault update`

::usage[vh vault update <vault> [options]]

::docs-table[vh vault update]{kind="options" from="cli:vault update" complete}
| Option | Aliases | Type | Default | Group | Summary | fact |
| --- | --- | --- | --- | --- | --- | --- |
| `--name` |  | `name` |  |  | New name of the vault. Its slug, its folder under the mount and its ID stay as they are. |  |
| `--description` | `--desc, -d` | `description` |  |  | Description of the vault. |  |
| `--quota` | `-q` | `size\|unlimited` |  |  | Storage quota (e.g. 10GB, 500MB). Use 'unlimited' to remove quota. |  |
| `--interval` | `--sync-interval` | `interval` |  |  | Sync interval in seconds (default 5m). |  |
| `--owner` | `-o` | `id\|name` |  |  | User ID or username of the vault owner (required if using name). |  |
| `--interactive` | `-i` | `flag` |  |  | Run in interactive mode, prompting for missing information. |  |
| `--on-sync-conflict` (Local vaults) | `--conflict` | `overwrite\|keep_both\|ask` |  | Local Vault Options | Conflict resolution strategy for local vaults. | `--on-sync-conflict (Local Vault Options)` |
| `--on-sync-conflict` (S3 vaults) | `--conflict` | `auto\|keep_local\|keep_remote\|ask` |  | S3 Vault Options | Conflict resolution strategy for S3 vaults (new vaults default to vaults.s3.default_remote_conflict_policy in config.yaml): what happens to a file that changed here and in the bucket. auto: the newer one wins, formerly keep_newest. It applies to buckets whose files have readable names; in an encrypted one nobody changes a file by hand, and hybrid has no such setting. | `--on-sync-conflict (S3 Vault Options)` |
| `--api-key` |  | `name\|id` |  | S3 Vault Options | Name or ID of the API key to access the S3 bucket. |  |
| `--bucket` |  | `name` |  | S3 Vault Options | Name of the S3 bucket. |  |
| `--storage-tier` | `--storage-class` | `tier` |  | S3 Vault Options | Storage tier for files uploaded from now on ('none' or 'default' clears it), such as `glacier_ir` or `deep_archive`. Files in `glacier` and `deep_archive` need a paid restore before they can be read. See [Storage tiers](/vaults/s3-r2-vaults#storage-tiers). |  |
| `--local-limit` |  | `size\|off` |  | S3 Vault Options | How much of the vault may stay on this server's disk ('off', the default, removes the limit). See [A limit for this server's disk](/vaults/s3-r2-vaults#a-limit-for-this-servers-disk). |  |
| `--sync-strategy` | `--strategy` | `hybrid\|cache\|mirror` |  | S3 Vault Options | Sync strategy for S3 vaults. hybrid: each file and folder at the top is stored on disk or in the cloud (vh fs store); new vaults are hybrid unless config.yaml says otherwise (vaults.s3.default_remote_sync_strategy), and cache without upstream encryption. mirror: every file is on this server and in the bucket; formerly also called sync, which is still accepted. |  |
| `--encrypt` |  | `flag` |  | S3 Vault Options | Enable upstream encryption for the S3 vault. |  |
| `--no-encrypt` |  | `flag` |  | S3 Vault Options | Disable upstream encryption for S3 vaults. |  |
| `--accept-overwrite-waiver` |  | `flag` |  | S3 Vault Options | Acknowledge the risks of enabling encryption on an upstream s3 bucket with existing files. |  |
| `--accept-decryption-waiver` |  | `flag` |  | S3 Vault Options | Acknowledge the risks of disabling encryption on an upstream s3 bucket with existing encrypted files. |  |

## `vh vault role`

Assign a vault role to a user, a group or a linked server, and add permission overrides for a path pattern:

```bash
vh vault role assign <vault> <role-id> --user alice
vh vault role assign <vault> <role-id> --group operators
vh vault role unassign <vault> <role-id> --user alice
vh vault role override add <vault> <role-id> --user alice --pattern "/finance/*" --deny-<permission>
vh vault role override list <vault> <role-id> --user alice
```

Override flags are `--allow-<permission>` and `--deny-<permission>`, named as `vh permission --type vault` lists them.

::docs-table[vh vault role]{#vh-vault-role-commands kind="commands" from="cli:vault role" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<vault>` | `ls` | read | List all role assignments for a specific vault. |
| `override` |  | `o` |  | Manage permission overrides for users or groups in a specific vault role. |
| `assign` | `<vault> <role_id>` |  | write | Assign a role to a user, a group or a linked server (--peer) for a specific vault. |
| `unassign` | `<vault> <role_id>` | `remove, rm-assn` | destructive | Remove a role assignment from a user, a group or a linked server (--peer: it falls back to its link's default) for a specific vault. |

### `vh vault role list`

::usage[vh vault role list <vault> [--owner id|name]]

::docs-table[vh vault role list]{kind="options" from="cli:vault role list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

### `vh vault role override`

::docs-table[vh vault role override]{#vh-vault-role-override-commands kind="commands" from="cli:vault role override" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `add` | `<vault> <role_id>` | `new, create, mk` | write | Add path-scoped permission overrides (--allow-`<perm>` / --deny-`<perm>`, see `vh permission vault`) to the vault role assigned to a user or group. |
| `update` | `<vault> <role_id> <bit_position>` | `set, modify, edit` | write | Update an override (by ID) on the vault role assigned to a user or group. |
| `remove` | `<vault> <role_id> <bit_position>` | `del, rm` | destructive | Remove a permission override (by bit position) from a user or group in a specific vault role. |
| `list` | `<vault> <role_id>` | `ls` | read | List permission overrides for a user or group in a specific vault role. |

### `vh vault role override add`

::usage[vh vault role override add <vault> <role_id> --user id|name [--pattern <glob>] [--owner id|name] [--enable] [--disable]]

::docs-table[vh vault role override add]{kind="options" from="cli:vault role override add" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g` | `id\|name` |  | yes | Specify the user or group the command is targeting. |
| `--pattern` |  | `glob` |  | no | Glob pattern to scope the override to specific paths (/reports/**). |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--enable` |  | `flag` |  | no | Enable the override (default). |
| `--disable` |  | `flag` |  | no | Disable the override. |

### `vh vault role override update`

::usage[vh vault role override update <vault> <role_id> <bit_position> --user id|name [options]]

::docs-table[vh vault role override update]{kind="options" from="cli:vault role override update" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g` | `id\|name` |  | yes | Specify the user or group the command is targeting. |
| `--pattern` |  | `glob` |  | no | Glob pattern to scope the override to specific paths (/reports/**). |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--allow` |  | `flag` |  | no | Make the override an allow. |
| `--deny` |  | `flag` |  | no | Make the override a deny. |
| `--enable` |  | `flag` |  | no | Enable the override (default). |
| `--disable` |  | `flag` |  | no | Disable the override. |

### `vh vault role override remove`

::usage[vh vault role override remove <vault> <role_id> <bit_position> --user id|name [--owner id|name]]

::docs-table[vh vault role override remove]{kind="options" from="cli:vault role override remove" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g` | `id\|name` |  | yes | Specify the user or group whose override to remove. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |

### `vh vault role override list`

::usage[vh vault role override list <vault> <role_id> --user id|name [--owner id|name]]

::docs-table[vh vault role override list]{kind="options" from="cli:vault role override list" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g` | `id\|name` |  | yes | Specify the user or group the command is targeting. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |

### `vh vault role assign`

::usage[vh vault role assign <vault> <role_id> --user id|name [--owner id|name]]

::docs-table[vh vault role assign]{kind="options" from="cli:vault role assign" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g, --peer` | `id\|name` |  | yes | The user or group the command is targeting, or a linked server (--peer: its number from `vh peer list`, node id, name or key; its role on this vault, implicit_deny for no access). |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |

### `vh vault role unassign`

::usage[vh vault role unassign <vault> <role_id> --user id|name [--owner id|name]]

::docs-table[vh vault role unassign]{kind="options" from="cli:vault role unassign" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--user` | `-u, --group, -g, --peer` | `id\|name` |  | yes | The user or group the command is targeting, or a linked server (--peer: its number from `vh peer list`, node id, name or key; its role on this vault, implicit_deny for no access). |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |

## `vh vault key`

Aliases include `vh vault keys`.

```bash
vh vault keys export <vault-or-all> --recipient <gpg-fingerprint> --output /var/lib/vaulthalla/vault-keys.json.gpg
vh vault keys rotate <vault-or-all> [--sync-now] [--yes]
vh vault keys import <vault> --file <export>|--recovery-kit <kit> [--salvage]
vh vault keys recipient add <vault> --public-key <key> [--label <text>]
```

`rotate` starts at once, except for a vault with several buckets or with archived objects: there it first reports what each
bucket would be sent, what is downloaded and what that costs, and starts with `--yes`
([Rotating The Key Of A Vault With Several Buckets](/vaults/s3-r2-vaults#rotating-the-key-of-a-vault-with-several-buckets)).

`--output` is written by the daemon, so it is an absolute path on the server. Unencrypted key exports are dangerous:
prefer `--recipient`.

`recipient` enrolls a public key from a recovery kit, so every key version of an S3 vault is wrapped to it in the
vault's bucket; `import --recovery-kit` restores keys with that kit after the host's vault master was lost. See
[Recovery Recipients](/vaults/secrets-and-key-export#recovery-recipients).

::docs-table[vh vault key]{#vh-vault-key-commands kind="commands" from="cli:vault key" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` | `<vault>` |  | read | Show each vault's key backup state: the current key version and its key check (a public fingerprint, never key material), the last exported version, whether a rotation is under way, and every key version the vault still needs (current, an unfinished rotation's outgoing key, retired versions recovery data references). |
| `export` | `<vault>` |  | read | Export an encryption key for a specific vault. |
| `import` | `<vault>` |  | destructive | Recover a vault's keys from a key export (vh vault keys export, or a Vaulthalla Desktop backup) when this host can no longer unseal them or no longer holds them: after the vault master was lost or replaced, or a database restored from an older backup. |
| `rotate` | `<vault>` | `renew` | destructive | Start an encryption key rotation for a vault (or 'all'). |
| `inspect` | `<vault>` | `info, show` | read | Show encryption key metadata (version, creation and rotation state) for a vault. |
| `recipient` |  | `recipients` |  | Manage a vault's recovery recipients: customer-held public keys its key versions are wrapped to (design: spec 03 §5). |

### `vh vault key status`

::usage[vh vault key status <vault> [--owner id|name] [--json]]

::docs-table[vh vault key status]{kind="options" from="cli:vault key status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault key export`

::usage[vh vault key export <vault> [--recipient <gpg-fingerprint>] [--output <file>] [--owner id|name]]

::docs-table[vh vault key export]{kind="options" from="cli:vault key export" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--recipient` | `-r` | `gpg-fingerprint` |  | GPG fingerprint to encrypt the exported key (if blank will not encrypt). |
| `--output` | `-o` | `file` |  | Output file for the exported key (if blank will print to stdout). |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

### `vh vault key import`

::usage[vh vault key import <vault> [options]]

::docs-table[vh vault key import]{kind="options" from="cli:vault key import" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--file` | `-f` | `path` |  | The key export to read (on your side; - for standard input). |
| `--recovery-kit` | `--kit` | `path` |  | Instead of --file: a recovery kit (vh-recovery kit create). Its seed unwraps the vault's key envelopes from the vault's bucket; only versions this node attested are restored. Read on your side; - for standard input. |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--confirm-name` |  | `name` |  | The vault's name, confirming the import without a terminal. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--salvage` |  | `flag` |  | Best effort for versions that can't be proven: re-encrypt what their key decrypts under a fresh key; never store the supplied key. |

### `vh vault key rotate`

::usage[vh vault key rotate <vault> [--owner id|name] [--now] [--yes]]

::docs-table[vh vault key rotate]{kind="options" from="cli:vault key rotate" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--now` | `--sync-now, --sync` | `flag` |  | Immediately synchronize the vault after key rotation. |
| `--yes` |  | `flag` |  | Start; without it, a rotation in a vault with several buckets or archived objects is only reported. |

### `vh vault key inspect`

::usage[vh vault key inspect <vault> [--owner id|name]]

::docs-table[vh vault key inspect]{kind="options" from="cli:vault key inspect" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

### `vh vault key recipient`

::docs-table[vh vault key recipient]{#vh-vault-key-recipient-commands kind="commands" from="cli:vault key recipient" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` | `<vault>` | `ls` | read | List the vault's recovery recipients (revoked ones included), the key versions wrapped to each and the vault's recovery state (D2): whether a recipient or a current export covers it, or it is recovery_material_missing. |
| `add` | `<vault>` | `enroll` | write | Enroll a recovery recipient on a vault: an X25519 public key from a recovery kit made on your own device (vh-recovery kit create), or with --account-key the recovery key this server pinned for its linked account (vh cloud key status). |
| `revoke` | `<vault> <grant_id>` | `remove, rm` | destructive | Revoke a recovery recipient: no new envelopes are written for it. |

### `vh vault key recipient list`

::usage[vh vault key recipient list <vault> [--owner id|name] [--json]]

::docs-table[vh vault key recipient list]{kind="options" from="cli:vault key recipient list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault key recipient add`

::usage[vh vault key recipient add <vault> [--owner id|name] [--public-key <key>] [--label <label>] [--json] [--account-key]]

::docs-table[vh vault key recipient add]{kind="options" from="cli:vault key recipient add" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--public-key` | `--key` | `key` |  | The recipient's X25519 public key (base64 or 64 hex digits). |
| `--label` |  | `label` |  | A name you recognize the kit by. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--account-key` |  | `flag` |  | Add the linked account's pinned recovery key instead of a public key. |

### `vh vault key recipient revoke`

::usage[vh vault key recipient revoke <vault> <grant_id> [--owner id|name] [--json]]

::docs-table[vh vault key recipient revoke]{kind="options" from="cli:vault key recipient revoke" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh vault format`

Shows how much of each vault is still stored in the legacy encryption format: live files and recovery blobs
(snapshots, local versions, upstream backlog), as items and bytes, the background conversion's state and what its last
pass did. See [Encryption](/vaults/encryption#content-format-and-conversion).

::docs-table[vh vault format]{#vh-vault-format-commands kind="commands" from="cli:vault format" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` | `<vault>` |  | read | Show the progress of the local format conversion: how many live files and recovery blobs (snapshots, local versions, upstream backlog) of each vault are still in the legacy encryption format and how many bytes they hold, the conversion's state (converted, pending, converting, blocked by a key rotation or salvage, disabled) and what its last pass did. |

### `vh vault format status`

::usage[vh vault format status <vault> [--owner id|name] [--json]]

::docs-table[vh vault format status]{kind="options" from="cli:vault format status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh vault migrate-layout`

::usage[vh vault migrate-layout <vault> [options]]

Moves an encrypting S3/R2 vault from path-named objects (`path_v0`) to opaque storage (`opaque_v1`): starts it (or
resumes it after a failure), shows where it stands, and after the waiting period lists and then deletes the old
path-named object versions. See
[Migrating A Vault To Opaque Storage](/vaults/encryption#migrating-a-vault-to-opaque-storage).

```bash
vh vault migrate-layout <vault> --status [--json]
vh vault migrate-layout <vault> [--accept-unpriced]
vh vault migrate-layout <vault> --cleanup [--confirm <vault name>]
```

::docs-table[vh vault migrate-layout]{kind="options" from="cli:vault migrate-layout" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--confirm` |  | `name` |  | With --cleanup: the vault's name, confirming the deletion of the legacy objects the dry run lists. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--status` |  | `flag` |  | Show the migration's state; change nothing. |
| `--cleanup` |  | `flag` |  | After the waiting period: list the legacy objects that would be deleted (with --confirm: delete them). |
| `--accept-unpriced` |  | `flag` |  | Start even when the cost can't be priced. |

## `vh vault storage`

Probes what the vault's bucket supports for writes that must never overwrite another writer's object (conditional
PUT honoured, rejected or ignored; object versions; GET with If-Match), records the result and deletes the few probe
objects it wrote. Every bucket is probed when a vault is created on it or moved to it; run this after the endpoint or
provider changed, or when a vault reports `bucket_capability_changed`. See
[Providers Without Conditional Writes](/vaults/s3-r2-vaults#providers-without-conditional-writes).

::docs-table[vh vault storage]{#vh-vault-storage-commands kind="commands" from="cli:vault storage" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `probe` | `<vault>` |  | write | Find out what the vault's bucket supports for writes that must never overwrite another writer's object, and record it. |

### `vh vault storage probe`

::usage[vh vault storage probe <vault> [--owner id|name] [--remote <remote>] [--json]]

::docs-table[vh vault storage probe]{kind="options" from="cli:vault storage probe" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

## `vh vault remote`

`attach` turns a local vault into an S3/R2 vault in place: it checks the vault and the bucket, then uploads the
vault's files in the background while it stays in use and switches it to the bucket once everything is verified;
`status` follows it; `abort` stops it before the switch and deletes what it uploaded. See
[Attaching A Bucket To A Local Vault](/vaults/s3-r2-vaults#attaching-a-bucket-to-a-local-vault). `detach` does the
reverse: it fetches and verifies every file on this server, copies the recovery envelopes into the database and then
makes the vault local, leaving the bucket as it is; `abort` stops a detach before the switch too. See
[Detaching A Bucket From A Vault](/vaults/s3-r2-vaults#detaching-a-bucket-from-a-vault). `access` limits what an
S3/R2 vault may do with its bucket (read-only: no uploads, deletes or manifest publish; none: no request at all); see
[Remote Access](/vaults/s3-r2-vaults#remote-access). `add`, `list`, `set` and `remove` give an encrypted vault that has a
bucket further ones, show and change them, and take one away again; see
[Several Buckets For One Vault](/vaults/s3-r2-vaults#several-buckets-for-one-vault). `catch-up` is for a server that was
restored from an older backup and finds its bucket newer than itself; see
[Buckets That Have Moved On](/vaults/backup-and-recovery#buckets-that-have-moved-on).

```bash
vh vault remote attach <vault> --api-key <key> --bucket <name> [--storage-tier <tier>] [--accept-unpriced]
vh vault remote status <vault-or-all>
vh vault remote access <vault> --set full|read-only|none [--reason <text>]
vh vault remote detach <vault> --confirm <vault name>
vh vault remote add <vault> --api-key <key> --bucket <name> [--name <remote>] [--yes]
vh vault remote list <vault>
vh vault remote set <vault> <remote> --read-rank <n>|auto | --pause | --resume | --tier <tier>
vh vault remote remove <vault> <remote> [--fetch-first] [--archived-ok] [--confirm <vault name>]
vh vault remote catch-up <vault>|all [--other-server-off] [--confirm <vault name>|all]
```

::docs-table[vh vault remote]{#vh-vault-remote-commands kind="commands" from="cli:vault remote" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `attach` | `<vault>` |  | destructive | Turn a local vault into an S3 or R2 vault in place: the vault keeps its ID, keys, permissions, shares and files, and its content is uploaded to the bucket you name as encrypted objects under opaque names. |
| `detach` | `<vault>` |  | destructive | Turn an S3 or R2 vault into a local vault in place: the vault keeps its ID, keys, permissions, shares and files, and from then on its content lives only on this host. |
| `access` | `<vault>` |  | write | Set what an S3 or R2 vault may still do with its bucket. |
| `status` | `<vault>` |  | read | Show where attaching a remote to a vault stands: the state (preparing, uploading, catching_up, verifying, cutover, done, failed or aborted), the bucket and how its manifest is published, the progress (files and bytes sent, the rate over the last minute and the time left when known), the cost estimate and what was actually sent, the last error, and after the switch the result of the vault's first sync pass. |
| `abort` | `<vault>` |  | destructive | Abort attaching a remote to a vault, detaching it or taking one of its buckets away, before the vault has switched. |
| `add` | `<vault>` |  | destructive | Give a vault that already has a bucket another one, for example Backblaze B2 beside AWS, so that every file is kept in both. |
| `list` | `<vault>` | `ls` | read | Show a vault's buckets: the name, provider, bucket, storage tier and state (filling, active or paused) of each, in which order it is read, and with several how many files it holds, what is still to be sent and why something waits. |
| `set` | `<vault> <remote>` |  | write | Change the settings of one of a vault's buckets. |
| `remove` | `<vault> <remote>` |  | destructive | Take one of a vault's several buckets away. |
| `catch-up` | `<vault>` |  | destructive | After this server was restored from an older backup: take in what an encrypted vault's bucket gained since. |

### `vh vault remote attach`

::usage[vh vault remote attach <vault> --api-key name|id --bucket <name> [--owner id|name] [--storage-tier <tier>] [--pricing-source <policy>] [--json] [--accept-unpriced]]

::docs-table[vh vault remote attach]{kind="options" from="cli:vault remote attach" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--api-key` |  | `name\|id` |  | yes | Name or ID of the API key that reaches the bucket. |
| `--bucket` |  | `name` |  | yes | The empty bucket the vault's content goes to. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--storage-tier` | `--storage-class` | `tier` |  | no | Storage tier for files uploaded from now on ('none' or 'default' clears it), such as `glacier_ir` or `deep_archive`. Files in `glacier` and `deep_archive` need a paid restore before they can be read. See [Storage tiers](/vaults/s3-r2-vaults#storage-tiers). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |
| `--pricing-source` |  | `policy` |  | no | Where this server may get storage prices from, while not chosen yet: sovereign (Full Sovereignty, the default answer when asked) or cloud-fallback (Sovereignty with Cloud Fallback). Super admins. |
| `--accept-unpriced` |  | `flag` |  | no | Start even when the cost can't be priced. |

### `vh vault remote detach`

::usage[vh vault remote detach <vault> --confirm <name> [--owner id|name] [--json]]

::docs-table[vh vault remote detach]{kind="options" from="cli:vault remote detach" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--confirm` |  | `name` |  | yes | The vault's name, confirming that it stops using its bucket. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

### `vh vault remote access`

::usage[vh vault remote access <vault> --set <mode> [--owner id|name] [--remote <remote>] [--all] [--reason <text>] [--json]]

::docs-table[vh vault remote access]{kind="options" from="cli:vault remote access" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--set` |  | `mode` |  | yes | full, read-only or none. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--reason` |  | `text` |  | no | Why (shown in the status and the audit trail). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |
| `--remote` |  | `remote` |  | no | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |
| `--all` |  | `flag` |  | no | Every bucket of the vault, instead of `--remote`. |

### `vh vault remote status`

::usage[vh vault remote status <vault> [--owner id|name] [--remote <remote>] [--json]]

::docs-table[vh vault remote status]{kind="options" from="cli:vault remote status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh vault remote abort`

::usage[vh vault remote abort <vault> --confirm <name> [--owner id|name] [--json]]

::docs-table[vh vault remote abort]{kind="options" from="cli:vault remote abort" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--confirm` |  | `name` |  | yes | The vault's name, confirming the abort. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

### `vh vault remote add`

::usage[vh vault remote add <vault> --api-key name|id --bucket <name> [--name <name>] [--storage-tier <tier>] [--owner id|name] [--yes] [--json]]

Without `--yes` nothing changes: the command checks the bucket and shows what would be uploaded, what must first be
downloaded from another of the vault's buckets, and what that costs.

::docs-table[vh vault remote add]{kind="options" from="cli:vault remote add" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--api-key` |  | `name\|id` |  | yes | Name or ID of the API key that reaches the bucket. |
| `--bucket` |  | `name` |  | yes | The empty bucket to add. |
| `--name` |  | `name` |  | no | What to call it in later commands: lowercase letters, digits, - and _ (default: from the provider, for example b2). |
| `--storage-tier` | `--storage-class` | `tier` |  | no | Storage tier for files uploaded from now on ('none' or 'default' clears it). |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--yes` |  | `flag` |  | no | Start; without it the command only reports. |
| `--json` | `-j` | `flag` |  | no | Output in JSON format. |

### `vh vault remote list`

::usage[vh vault remote list <vault> [--owner id|name] [--json]]

::docs-table[vh vault remote list]{kind="options" from="cli:vault remote list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault remote set`

::usage[vh vault remote set <vault> <remote> [--read-rank <rank>] [--pause] [--resume] [--tier <tier>] [--owner id|name] [--json]]

::docs-table[vh vault remote set]{kind="options" from="cli:vault remote set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--read-rank` |  | `rank` |  | 0 to 1000, the lowest is read first; auto: by price. |
| `--pause` |  | `flag` |  | Send no request to the bucket until it is resumed. |
| `--resume` |  | `flag` |  | Use a paused bucket again. |
| `--tier` |  | `tier` |  | Storage tier for new uploads to this bucket; default clears it. |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault remote remove`

::usage[vh vault remote remove <vault> <remote> [--confirm <name>] [--fetch-first] [--archived-ok] [--owner id|name] [--json]]

Without `--confirm` nothing changes: the command shows what only this bucket holds, and what is in the way. The bucket
itself is never changed. See [Taking A Bucket Away](/vaults/s3-r2-vaults#taking-a-bucket-away).

::docs-table[vh vault remote remove]{kind="options" from="cli:vault remote remove" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--confirm` |  | `name` |  | The vault's name, confirming that it stops using the bucket; without it the command only reports. |
| `--fetch-first` |  | `flag` |  | Download the files only this bucket has to this server's disk first. |
| `--archived-ok` |  | `flag` |  | Accept that some files are left only in archived copies. |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault remote catch-up`

::usage[vh vault remote catch-up <vault>|all [--owner id|name] [--remote <remote>] [--confirm <name>] [--json] [--other-server-off]]

When this server can prove that it published the bucket's newer state itself, it takes that in on its own, and this command
isn't needed. For the rest, `all` asks about every vault of the server at once, and one answer (`--confirm all`) covers them.

Without `--confirm` nothing changes: the command asks the bucket, and shows how many files would come in, be replaced, or go
to the trash here because they were deleted after the backup was made. With it, the next sync, which starts at once, takes in
exactly the state that was shown. Only encrypted vaults with opaque storage can tell that their bucket is newer. See
[Buckets That Have Moved On](/vaults/backup-and-recovery#buckets-that-have-moved-on).

::docs-table[vh vault remote catch-up]{kind="options" from="cli:vault remote catch-up" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |
| `--confirm` |  | `name` |  | The vault's name (or `all`), confirming that the bucket's state is taken in; without it the command only reports. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--other-server-off` |  | `flag` |  | The other server that wrote to the bucket is switched off. |

## `vh vault sync`

::usage[vh vault sync <vault> [--owner id|name] [--remote <remote>]]

`vh vault sync <vault>` runs a sync pass now; the subcommands show and change the vault's sync policy and feed it
inventory or event data. S3/R2 sync policy fields include strategy, conflict policy, interval, request budgets, and
maximum remote-index age. On a vault with several buckets a pass runs for each of them, or for the one `--remote` names;
`dry-run` shows the plan of each, and `reconcile` and `inventory` need `--remote`. Resolving conflicts is [vh sync resolve](/cli/sync). See [Sync](/vaults/sync) and
[Request Budgets](/cost-control/request-budgets).

```bash
vh vault sync <vault>
vh vault sync set <vault> --interval 15m
vh vault sync runs <vault> --since 24h
vh vault sync dry-run <vault>
vh vault sync inventory <vault> --file inventory.csv
vh vault sync events <vault> --file s3-events.json
vh vault sync reconcile <vault> --allow-list-scan
```

::docs-table[vh vault sync]{#vh-vault-sync-commands kind="commands" from="cli:vault sync" complete omit="join, leave, replica, --owner, --remote"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `info` | `<vault>` | `show, get` | read | Display the current synchronization settings for a specific vault, and what is recorded of its bucket (of each, with several). |
| `runs` | `<vault>` | `history` | read | The sync runs recorded for a vault, the newest first: when each started, how long it took, how it ended, what it did, and what went wrong. |
| `dry-run` | `<vault>` | `dryrun, plan` | read | Estimate S3 request and byte pressure for the next sync plan without executing file changes using the local remote index. |
| `reconcile` | `<vault>` |  | write | Refresh the remote S3 object index using an explicit ListObjectsV2 reconciliation pass. |
| `hybrid` | `<vault>` |  | destructive | Make an S3 vault hybrid: each file and folder at its top is then stored on disk or in the cloud as a whole (vh fs store). |
| `bucket` | `<vault>` |  | write | Show how a vault and its bucket get on: when the bucket was last listed, what was changed there by hand and taken over or put back, which files wait, and which objects are not taken over and why. When a bucket turns out not to be the one the vault knew, syncing stops and nothing is removed here: --upload-again takes the bucket for a new one and sends every file. |
| `outside` |  |  | write | What was changed in a bucket without Vaulthalla, and which version stays: `list`, `show`, `keep`, `mine`, `theirs`, `hold`. |
| `inventory` | `<vault>` | `import-inventory, inventory-import` | write | Import a local S3 Inventory CSV into the remote object index without downloading object bodies. |
| `events` | `<vault>` | `ingest-events, event` | write | Feed saved S3 Event Notifications JSON (or an SQS message dump) through the event pipeline: stored in the durable inbox, applied to the remote object index, then synced by a pass scoped to the affected keys. |
| `set` | `<vault>` | `update, modify, edit` | write | Set or update synchronization settings for a specific vault. |

### `vh vault sync info`

::usage[vh vault sync info <vault> [--owner id|name]]

::docs-table[vh vault sync info]{kind="options" from="cli:vault sync info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |

### `vh vault sync runs`

::usage[vh vault sync runs <vault> [--owner id|name] [--since <time>] [--until <time>] [--limit <n>] [--before <id>] [--json]]

Needs what the vault's sync health in the console needs: owning the vault, or the admin vault permissions View and ViewStats on it.
Runs are kept for 30 days (`sync.event_audit_retention_days`). A busy server keeps fewer of those that succeeded: the newest
`sync.event_audit_max_entries` of all vaults ([Configuration](/reference/configuration)); of its other runs a vault keeps its newest
that many. A run that somebody stopped is `cancelled` and not a failure: its bucket was paused or removed, sync was turned off, the
vault's settings changed, or the server was stopped. It says which, and the next run does the rest. A run that the server couldn't end
itself, after a crash for example, is closed as `cancelled` at the next start; it ends at its last sign of life, and how long it took is a
dash, as nobody saw it end. Either way it keeps what it had moved, after a crash up to some ten seconds before. The bucket is the one the
run worked with, also when the vault has another one since or none; a dash where that wasn't recorded.

::docs-table[vh vault sync runs]{kind="options" from="cli:vault sync runs" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--since` |  | `time` |  | Started from this time on: a time ago (30m, 24h, 7d), YYYY-MM-DD or "YYYY-MM-DD HH:MM" (UTC), or Unix seconds. |
| `--until` |  | `time` |  | Started before this time, written the same way. |
| `--limit` |  | `n` | `100` | How many runs (1..500). |
| `--before` |  | `id` |  | Only runs older than the one with this ID, for the next page. |
| `--json` | `-j` | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh vault sync dry-run`

::usage[vh vault sync dry-run <vault> [--owner id|name] [--remote <remote>] [--refresh-index] [--refresh-pricing] [--no-pricing]]

::docs-table[vh vault sync dry-run]{kind="options" from="cli:vault sync dry-run" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--refresh-index` | `--refresh-remote-index` | `flag` |  | Refresh the remote index manifest before planning. Requires sync trigger permission and may issue S3 HEAD/GET requests. |
| `--refresh-pricing` |  | `flag` |  | Ask for a price catalog fetch in the background now; this dry-run prices from the catalog already cached. |
| `--no-pricing` |  | `flag` |  | Skip storage-rate price estimates for this dry-run. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh vault sync reconcile`

::usage[vh vault sync reconcile <vault> [--owner id|name] [--remote <remote>] [--allow-list-scan]]

::docs-table[vh vault sync reconcile]{kind="options" from="cli:vault sync reconcile" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--allow-list-scan` |  | `flag` |  | Allow a full S3 ListObjectsV2 scan when no LIST budget is configured. |
| `--remote` |  | `remote` |  | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh vault sync hybrid`

::usage[vh vault sync hybrid <vault> [--owner id|name] [--yes] [--archived-ok] [--json]]

::docs-table[vh vault sync hybrid]{kind="options" from="cli:vault sync hybrid" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--yes` |  | `flag` |  | Go ahead; without it the command only reports. |
| `--archived-ok` |  | `flag` |  | Go ahead though the bucket archives files that would be stored there only, so that opening one takes a paid restore that lasts hours. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

Without `--yes` nothing changes. The change itself moves no file. To store something in another way than proposed, change it
afterwards with [`vh fs store`](/cli/fs#vh-fs-store), or convert the vault in the web console, where you choose for each entry.
See [Making An Existing Vault Hybrid](/vaults/s3-r2-vaults#making-an-existing-vault-hybrid).

### `vh vault sync bucket`

::usage[vh vault sync bucket <vault> [--owner id|name] [--upload-again] [--json]]

::docs-table[vh vault sync bucket]{kind="options" from="cli:vault sync bucket" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--upload-again` |  | `flag` |  | Upload every file to the bucket again, once syncing with it stopped. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

It answers from the server's records and makes no request to the provider. See
[When The Bucket Changes](/vaults/sync#when-the-bucket-changes).

### `vh vault sync outside`

What was changed in a bucket without Vaulthalla, and which version stays. See [Smart Versioning](/vaults/sync#smart-versioning).
`vh vault sync outside` alone lists what waits for a decision in every vault.

::usage[vh vault sync outside list [vault] [--owner id|name] [--json]]

::docs-table[vh vault sync outside list]{kind="options" from="cli:vault sync outside list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

::usage[vh vault sync outside show <event> [--offset count] [--json]]

::docs-table[vh vault sync outside show]{kind="options" from="cli:vault sync outside show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--offset` |  | `count` |  | Go on after this many files. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

::usage[vh vault sync outside keep <event> [file] [--json]]

::docs-table[vh vault sync outside keep]{kind="options" from="cli:vault sync outside keep" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

::usage[vh vault sync outside mine <event> [file] [--yes] [--json]]

::docs-table[vh vault sync outside mine]{kind="options" from="cli:vault sync outside mine" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask: confirm the upload (for scripts). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

::usage[vh vault sync outside theirs <event> [file] [--yes] [--json]]

::docs-table[vh vault sync outside theirs]{kind="options" from="cli:vault sync outside theirs" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--yes` |  | `flag` |  | Don't ask: confirm the upload (for scripts). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

::usage[vh vault sync outside hold <event>]

`keep`, `mine` and `theirs` take the ids of files, as `show` prints them, or decide about the whole event. `mine` brings back the
last versions made through Vaulthalla. `theirs` takes the bucket's version of files that changed on both sides. `hold` keeps the
versions of an event that is larger than the server's limit until somebody decides.

### `vh vault sync inventory`

::usage[vh vault sync inventory <vault> --file <path> [--owner id|name] [--remote <remote>] [--schema <columns>] [--has-header]]

::docs-table[vh vault sync inventory]{kind="options" from="cli:vault sync inventory" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--file` |  | `path` |  | yes | Path to a local S3 Inventory CSV file. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |
| `--schema` |  | `columns` |  | no | Comma-separated CSV columns when the inventory file has no header. |
| `--has-header` | `--header` | `flag` |  | no | Treat the first inventory CSV row as a header row. |
| `--remote` |  | `remote` |  | no | Which of the vault's buckets, by its remote's name or ID or the bucket's name (`vh vault remote list`); needed only with several. |

### `vh vault sync events`

::usage[vh vault sync events <vault> --file <path> [--owner id|name]]

::docs-table[vh vault sync events]{kind="options" from="cli:vault sync events" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--file` |  | `path` |  | yes | Path to an S3 Event Notifications JSON file. |
| `--owner` | `-o` | `id\|name` |  | no | User ID or username of the vault owner (required if using name). |

### `vh vault sync set`

::usage[vh vault sync set <vault> [options]]

::docs-table[vh vault sync set]{kind="options" from="cli:vault sync set" complete}
| Option | Aliases | Type | Default | Group | Summary | fact |
| --- | --- | --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  |  | User ID or username of the vault owner (required if using name). |  |
| `--interval` | `--sync-interval` | `interval` |  |  | Sync interval in seconds (default 5m). |  |
| `--on-sync-conflict` (Local vaults) | `--conflict` | `overwrite\|keep_both\|ask` |  | Local Vault Options | Conflict resolution strategy for local vaults. | `--on-sync-conflict (Local Vault Options)` |
| `--on-sync-conflict` (S3 vaults) | `--conflict` | `auto\|keep_local\|keep_remote\|ask` |  | S3 Vault Options | Conflict resolution strategy for S3 vaults (new vaults default to vaults.s3.default_remote_conflict_policy in config.yaml): what happens to a file that changed here and in the bucket. auto: the newer one wins, formerly keep_newest. It applies to buckets whose files have readable names; in an encrypted one nobody changes a file by hand, and hybrid has no such setting. | `--on-sync-conflict (S3 Vault Options)` |
| `--list-every` |  | `duration` |  | S3 Vault Options | How often the bucket is listed, to notice what was changed there by hand (1h, 1d, or auto: hourly up to 100,000 objects, daily above). 0 lists it only on request. Not needed while event-driven sync works. |  |
| `--sync-strategy` | `--strategy` | `hybrid\|cache\|mirror` |  | S3 Vault Options | Sync strategy for S3 vaults. hybrid: each file and folder at the top is stored on disk or in the cloud (vh fs store); new vaults are hybrid unless config.yaml says otherwise (vaults.s3.default_remote_sync_strategy), and cache without upstream encryption. mirror: every file is on this server and in the bucket; formerly also called sync, which is still accepted. |  |
| `--s3-budget-preset` | `--budget-preset` | `conservative\|balanced\|bulk\|unlimited` |  | S3 Vault Options | Apply an S3 budget preset. Individual budget flags override preset fields. |  |
| `--max-remote-index-age` | `--remote-index-age` | `duration` |  | S3 Vault Options | Maximum age for trusting the local S3 remote index when manifest refresh fails; use 'unlimited' to clear. |  |
| `--s3-budget-list` |  | `count` |  | S3 Vault Options | Maximum LIST requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-head` |  | `count` |  | S3 Vault Options | Maximum HEAD requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-get` |  | `count` |  | S3 Vault Options | Maximum GET requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-put` |  | `count` |  | S3 Vault Options | Maximum PUT requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-copy` |  | `count` |  | S3 Vault Options | Maximum COPY requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-delete` |  | `count` |  | S3 Vault Options | Maximum DELETE requests per S3 sync run; use 'unlimited' to clear. |  |
| `--s3-budget-download-bytes` |  | `size` |  | S3 Vault Options | The most an S3 sync run may download, e.g. 10GB; use 'unlimited' to clear. |  |

## `vh vault recovery`

Earlier versions of files come from three places: local snapshots you take, local versions kept automatically when
local versioning is on, and the provider's own object versions (an AWS S3 bucket with versioning enabled, or a
Backblaze B2 bucket, which always keeps versions). These commands set where they come from; finding and restoring
them is [vh recovery](/cli/recovery). Undeleting a whole vault is `vh vault restore`. See
[File Recovery](/vaults/recovery).

::docs-table[vh vault recovery]{#vh-vault-recovery-commands kind="commands" from="cli:vault recovery" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` | `<vault>` | `info, show` | read | A vault's recovery mode, local versioning, snapshot and version storage, the upstream backlog and the bucket's versioning state. |
| `set` | `<vault>` | `update` | write | Change a vault's recovery settings. |
| `suspend` | `<vault>` |  | write | Suspend versioning on the vault's bucket (AWS S3). |
| `disclosure` | `<vault>` | `estimate` | read | Show the cost disclosure for turning on provider versioning (read-only: at most one admin call, no object requests). |

### `vh vault recovery status`

::usage[vh vault recovery status <vault> [--owner id|name] [--refresh] [--json]]

::docs-table[vh vault recovery status]{kind="options" from="cli:vault recovery status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--refresh` |  | `flag` |  | Read the bucket's versioning, lifecycle rules and object lock again (AWS: one admin round trip; Backblaze B2 also reads its lifecycle rules through the native API). |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

### `vh vault recovery set`

::usage[vh vault recovery set <vault> [options]]

::docs-table[vh vault recovery set]{kind="options" from="cli:vault recovery set" complete}
| Option | Aliases | Type | Default | Group | Summary |
| --- | --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  |  | User ID or username of the vault owner (required if using a name). |
| `--yes` |  | `flag` |  |  | Don't ask: confirm the action (for scripts). |
| `--json` |  | `flag` |  |  | Print the result as JSON (the ws shapes). |
| `--local-versioning` |  | `on\|off` |  | Local versioning | Keep the prior generation of every changed file. |
| `--keep-last` |  | `n` |  | Local versioning | Keep at most N versions per file. |
| `--max-age-days` |  | `n` |  | Local versioning | Drop versions older than N days. |
| `--version-quota` |  | `size` |  | Local versioning | Storage quota for local versions. |
| `--retention` |  | `30d\|90d\|365d\|indefinite` |  | Provider versioning | How long provider versioning keeps old versions. |
| `--accept-unpriced` |  | `flag` |  | Provider versioning | Accept recurring charges that can't be estimated. |
| `--accept-retention-shortening` |  | `flag` |  | Provider versioning | Accept that a shorter retention deletes history sooner. |
| `--adopt-bucket` |  | `flag` |  | Provider versioning | Adopt the vault's own unmanaged bucket in the same step. |
| `--mode` |  | `off\|local-snapshots\|provider-versioning` |  | Recovery mode | Vault recovery mode. |
| `--snapshot-quota` |  | `size` |  | Recovery mode | Snapshot storage quota (0 = none). |
| `--cost-alert` |  | `amount` |  | Recovery mode | Notify when the projected monthly versioning cost exceeds this amount (catalog currency; 'none' clears it). |

`--mode provider-versioning` always fetches and prints the cost disclosure first (provider, bucket, region, storage
class, current data, observed or illustrative write traffic, the estimated monthly additional storage, growth over
12 months, retention, confidence and catalog freshness, what is not included, and the consequences, including that
AWS can't return a bucket to unversioned, only suspend it). In a terminal you then type `ENABLE VERSIONING`, and when
the cost can't be estimated you accept that separately (`ACCEPT UNPRICED`). Without a terminal it needs `--yes`, plus
`--accept-unpriced` when unpriced. A shorter retention deletes history sooner and is asked separately (`SHORTEN`, or
`--accept-retention-shortening`), and so is adopting the vault's unmanaged bucket (`ADOPT`, or `--adopt-bucket`).

`--retention` takes `30d`, `90d`, `365d`, `indefinite` or any number of days from 1 to 36500; there is no default.
Changing the mode never suspends a versioned AWS bucket; `suspend` does (type `SUSPEND`, or `--yes`), and it deletes
nothing. On Backblaze B2 (always versioned, no suspend), `--mode off` or `--mode local-snapshots` makes the bucket keep
only the latest version, and `--retention` is B2's lifecycle rule; whenever that deletes history that exists now it
needs `--accept-retention-shortening` (and, in the web console, a step-up). See
[Provider Versioning On Backblaze B2](/vaults/recovery#provider-versioning-on-backblaze-b2).

Local versioning flags you leave out keep their stored values; `--keep-last 0`, `--max-age-days 0` and
`--version-quota 0` remove the limit, and `--cost-alert none` clears the alert.

### `vh vault recovery suspend`

::usage[vh vault recovery suspend <vault> [--owner id|name] [--yes]]

::docs-table[vh vault recovery suspend]{kind="options" from="cli:vault recovery suspend" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--yes` |  | `flag` |  | Don't ask: confirm the action (for scripts). |

### `vh vault recovery disclosure`

::usage[vh vault recovery disclosure <vault> [--owner id|name] [--retention 30d|90d|365d|indefinite] [--json]]

::docs-table[vh vault recovery disclosure]{kind="options" from="cli:vault recovery disclosure" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using a name). |
| `--retention` |  | `30d\|90d\|365d\|indefinite` |  | How long provider versioning keeps old versions. |
| `--json` |  | `flag` |  | Print the result as JSON (the ws shapes). |

## `vh vault read-grant`

A read grant is a read-only S3 gateway credential plus a read-only upstream key (Backblaze B2) for one vault, returned
only as an OpenPGP message encrypted to pinned recipients. Pinning a recipient is for super admins (step-up of family
secrets; agents refused); issuing needs `vault.sync.action.read_grants` on the vault. See
[Vault Read Grants](/vaults/read-grants).

```bash
vh vault read-grant recipient add --fingerprint <fingerprint> --key-file <file|-> | --keyserver <https-url> [--label <text>]
vh vault read-grant issue <vault> --recipient <fingerprint> [--recipient <fingerprint>] [--gateway-only] [--json]
vh vault read-grant show <grant> [--ciphertext]
vh vault read-grant revoke <grant>
```

::docs-table[vh vault read-grant]{#vh-vault-read-grant-commands kind="commands" from="cli:vault read-grant" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `issue` | `<vault>` | `create` | write | Issue a read grant for a vault: a new S3 gateway credential that can only read this vault, and (for a vault with an upstream bucket whose objects are stored readable) a new read-only provider key restricted to that bucket (Backblaze B2: listBuckets, listFiles, readFiles), minted with the API key the vault already uses. |
| `list` |  | `ls` | read | List read grants: of one vault, or of every vault where you hold vault.sync.action.read_grants. |
| `show` | `<grant>` | `info` | read | Show one read grant. |
| `revoke` | `<grant>` | `remove, rm` | destructive | Revoke a read grant: deletes its S3 gateway credential and its upstream key (Backblaze B2 b2_delete_key). |
| `recipient` |  | `recipients` |  | The OpenPGP public keys read grants may be encrypted to, pinned by fingerprint. |

### `vh vault read-grant issue`

::usage[vh vault read-grant issue <vault> [--owner id|name] [--recipient <fingerprint>] [--json] [--gateway-only]]

::docs-table[vh vault read-grant issue]{kind="options" from="cli:vault read-grant issue" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--recipient` |  | `fingerprint` |  | A pinned recipient's fingerprint (vh vault read-grant recipient list); give it twice to encrypt to two recipients. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--gateway-only` |  | `flag` |  | Issue the S3 gateway half alone (a local vault, or one that encrypts its objects upstream). |

### `vh vault read-grant list`

::usage[vh vault read-grant list [--owner id|name] [--vault <vault>] [--json] [--all]]

::docs-table[vh vault read-grant list]{kind="options" from="cli:vault read-grant list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name). |
| `--vault` |  | `vault` |  | Only this vault's grants (name or ID). |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--all` |  | `flag` |  | Include revoked grants. |

### `vh vault read-grant show`

::usage[vh vault read-grant show <grant> [--json] [--ciphertext]]

::docs-table[vh vault read-grant show]{kind="options" from="cli:vault read-grant show" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--ciphertext` |  | `flag` |  | Print the armored OpenPGP message. |

### `vh vault read-grant revoke`

::usage[vh vault read-grant revoke <grant> [--json]]

::docs-table[vh vault read-grant revoke]{kind="options" from="cli:vault read-grant revoke" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault read-grant recipient`

::docs-table[vh vault read-grant recipient]{#vh-vault-read-grant-recipient-commands kind="commands" from="cli:vault read-grant recipient" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the pinned read-grant recipients (OpenPGP public keys, by fingerprint). |
| `add` |  | `pin` | write | Pin a read-grant recipient: an OpenPGP public key, by its full 40-hex fingerprint. |
| `remove` | `<fingerprint>` | `rm, unpin` | destructive | Unpin a read-grant recipient: no new grant is encrypted to it. |

### `vh vault read-grant recipient list`

::usage[vh vault read-grant recipient list [--json] [--all]]

::docs-table[vh vault read-grant recipient list]{kind="options" from="cli:vault read-grant recipient list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |
| `--all` |  | `flag` |  | Include removed recipients. |

### `vh vault read-grant recipient add`

::usage[vh vault read-grant recipient add [--fingerprint <fingerprint>] [--key-file <path>] [--keyserver <url>] [--label <label>] [--json]]

::docs-table[vh vault read-grant recipient add]{kind="options" from="cli:vault read-grant recipient add" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--fingerprint` |  | `fingerprint` |  | The key's full 40-hex fingerprint. |
| `--key-file` |  | `path` |  | The armored public key (- for standard input). |
| `--keyserver` |  | `url` |  | Fetch the key from this keyserver by its fingerprint (https). |
| `--label` |  | `label` |  | A name you recognize the key by. |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

### `vh vault read-grant recipient remove`

::usage[vh vault read-grant recipient remove <fingerprint> [--json]]

::docs-table[vh vault read-grant recipient remove]{kind="options" from="cli:vault read-grant recipient remove" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format. |

## `vh vault identity`

An optional identity check on one vault: before its contents open, the signed-in person proves again who they are (a
passkey or password in the web console, the paired Mac's approval key in Vaulthalla Desktop). Off by default. Agents
(MCP, scoped devices) can never pass it, and the node's FUSE mount hides a protected vault. See
[Multi-factor sign-in](/admin/mfa) for the model and the node-wide switch.

::docs-table[vh vault identity]{#vh-vault-identity-commands kind="commands" from="cli:vault identity" complete omit="join, leave, replica"}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `status` | `<vault>` | `info` | read | Show whether the vault's contents need an identity check (its own setting, or auth.identity_check.all_vaults for every vault), and whether the S3 gateway and share links may still reach it. |
| `set` | `<vault>` |  | write | Turn the vault's identity check on or off. |

### `vh vault identity status`

::usage[vh vault identity status <vault> [--owner <id|name>] [--json]]

::docs-table[vh vault identity status]{kind="options" from="cli:vault identity status" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name) |
| `--json` | `-j` | `flag` |  | Output in JSON format |

### `vh vault identity set`

Turning the check on needs nothing more. Turning it off, or letting the S3 gateway or share links reach a protected
vault, needs an identity-verified session, so do that in the web console or Vaulthalla Desktop. The S3 gateway and
share links bypass the identity check and are not recommended for protected vaults.

::usage[vh vault identity set <vault> [--required on|off] [--allow-s3 on|off] [--allow-shares on|off] [--owner <id|name>] [--json]]

::docs-table[vh vault identity set]{kind="options" from="cli:vault identity set" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--required` |  | `on\|off` |  | The identity check: on or off |
| `--allow-s3` |  | `on\|off` |  | Let the S3 gateway reach the protected vault: on or off |
| `--allow-shares` |  | `on\|off` |  | Let share links be made for and used on the protected vault: on or off |
| `--owner` | `-o` | `id\|name` |  | User ID or username of the vault owner (required if using name) |
| `--json` | `-j` | `flag` |  | Output in JSON format |

## `vh vault opaque`

An opaque vault is one this server hosts as ciphertext only, for a key owner elsewhere: it holds no usable keys for it
and can't read its contents. All this server can do with one is show its read-outs and dump it; every other command
refuses it with exit status 77 and `opaque_vault`, and it appears in no other vault list. Super admins, or an admin
whose role holds **Dump opaque vaults** (`admin.mirror.dump_opaque`), from `vh` on this server; nothing over a link
reaches these commands. Accepting
an opaque copy a linked server offers (`vh mirror opaque accept`, see [vh mirror](/cli/mirror#vh-mirror-opaque))
creates one here; it holds what its key owner publishes to it (after every change there): the vault's encrypted
files, its encrypted manifest generations and its recovery envelopes, none of which this server can open.

::docs-table[vh vault opaque]{#vh-vault-opaque-commands kind="commands" from="cli:vault opaque" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `list` |  | `ls` | read | List the opaque vaults this server hosts: each one's display name, storage used, object count, key owner and last manifest generation. |
| `info` | `<vault>` | `show, get` | read | Show one opaque vault's read-outs: display name, the owner's vault uid, storage used, object count (and how many no manifest generation names yet), the key owner's node id and key fingerprint, and the last manifest generation with when it arrived (and a closed copy's discard date). |
| `dump` | `<vault> <dest>` |  | read | Stream the whole opaque vault as ciphertext to a local file (or - for stdout): one tar archive of every object, every encrypted manifest generation and an index (vault.json) with their sizes and BLAKE2b-256 hashes. |

### `vh vault opaque list`

::usage[vh vault opaque list [--json]]

::docs-table[vh vault opaque list]{kind="options" from="cli:vault opaque list" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format |

### `vh vault opaque info`

::usage[vh vault opaque info <vault> [--json]]

`<vault>` is the opaque vault's number on this server, as `vh vault opaque list` shows it.

::docs-table[vh vault opaque info]{kind="options" from="cli:vault opaque info" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--json` | `-j` | `flag` |  | Output in JSON format |

### `vh vault opaque dump`

::usage[vh vault opaque dump <vault> <dest>]

Streams the vault to the machine `vh` runs on: `<dest>` is a local file, or `-` for standard output. Nothing is
written on the server, and the file is kept only when every byte arrived. Writes from the key owner wait while the
dump runs. A person runs it: an agent (`vh mcp`) is refused. Each dump is recorded in the audit trail. This is the
only way the ciphertext of an orphaned copy leaves this server other than a proven claim
([vh mirror opaque orphans](/cli/mirror#vh-mirror-opaque-orphans)).

```bash
vh vault opaque dump 12 ./vault-12.tar
tar -xf vault-12.tar          # opaque-vault-<uid>/objects/, manifests/, vault.json
```

Held bytes that no longer match their recorded size or hash are put in as they are and marked `damaged` in
`vault.json`; the command says so on standard error and still exits 0.
