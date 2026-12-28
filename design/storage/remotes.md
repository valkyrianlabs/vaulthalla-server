# Several remotes per vault: equal remotes

Status: the principles and rules for a vault with more than one bucket (track M of the server mirror plan, 2026-11-25).
The schema, behaviour, contract, slices and tests are in [`several-buckets.md`](several-buckets.md); where a detail is
in both, that document decides. Its slices 1a, 1b, 2a and 2b are implemented: a vault's buckets are `vault_remote` rows
(migrations 203 and 204), the engine and sync work with several, and `vh vault remote add` adds one. This document does not cover managed storage's provisioning of a remote
(`design/cloud/managed-remotes.md`) or the server mirror (`design/peers/`).

## Decided and given

- **Remotes are equal** (decided 2026-11-25): no primary with copies. Every remote of a vault is kept complete, a
  change made directly in any of them reaches the others, and the vault can be recovered from any one alone. The first
  version takes encrypted `opaque_v1` vaults only, whose buckets nobody edits by hand.
- **This replaces "one bucket per vault"** (decided 2026-11-12; `design/encryption/06-publish-without-preconditions.md`,
  `design/cloud/mirrors.md`, `design/cloud/managed-remotes.md`) as the model. Those documents stay true for a vault
  with one remote, which remains the default.
- **Compatibility:** the database is migrated once, in one transaction that loses nothing and has no downgrade. The wire
  contract only gains fields: protocol v1 is a frozen baseline.
- **Given, from the encryption specs:** sealed objects are portable between buckets and providers. A VHF1 header binds
  the vault, the object, the key version and a salt, never a bucket (spec 02 §3). The same holds for KEV1 key
  envelopes. A manifest is not portable: its entries carry the provider's ETag and version ids, and its root carries
  the bucket's publish mode (spec 03 §3.3; spec 06).

## State that belongs to a bucket

Keyed by remote since migration 203: `remote_object_index`, `remote_manifest_{state,root,gc,base,pending}`,
`sync_file_baseline`, `vault_remote_access`, `directory_storage_tier`, `upstream_object_version`,
`vault_upstream_usage_daily`, `sync_event`.

Still per vault, although each describes one bucket. The features behind them are refused for a vault with several
remotes until they take one: applying other writers' roots (`manifest_apply_report`, `manifest_apply_deferred`,
`manifest_writer_root`, `manifest_foreign_envelope`, `manifest_shared_purge`), `sync_conflicts`,
`file_versions.upstream_state`, bucket events (`upstream_write_intent`, `upstream_event_subscription`,
`upstream_event_inbox`), provider versioning in `vault_recovery_policy`, `vault_remote_attach`, `vault_remote_detach`,
`vault_layout_migration`, `vault_cloud_storage` and `cloud_recovery_vault`.

Per vault on purpose: `sync` and `rsync` (one strategy and conflict policy) and `vault_key_envelope` (the same bytes go to
every bucket). Per bucket from the start: protection locks (`BucketIdentity`) and `upstream_bucket`.

## The model: the local vault is the hub

```
              bucket A  <──sync──>  ┌──────────────┐  <──sync──>  bucket B
                                    │ local vault  │
              bucket C  <──sync──>  └──────────────┘
```

- **A remote** is one bucket binding of a vault: credentials, bucket, storage tier, layout, publish mode, probe
  result, and all the sync state that describes that bucket.
- **Each remote syncs with the local vault independently**, with the pass that exists today. Remotes never talk to
  each other. A file changed directly in bucket A is taken into the local vault by A's pass and sent to B and C by
  theirs.
- **The vault's strategy and conflict policy apply to every remote.** Per-remote overrides are left for later.
- **Each remote has its own manifest chain**, in its own publish mode. The local database is the tree; each chain is
  that tree as published to one bucket.
- **Recovery:** `vh vault recover` needs one remote and the keys, as today. Each remote holds the envelopes and a
  complete chain.
- **Layout:** all remotes of a vault share one `storage_layout` and one `encrypt_upstream`. A vault is encrypted
  upstream everywhere or nowhere.

### Where equal needs a rule

| Question | Rule |
|---|---|
| A file is not on disk (`cache`): which remote is it read from? | The vault's read order: by default the remote with the lowest estimated egress price, then the one added first. Editable. On failure, the next |
| When may a local copy be released under `cache`? | When every remote holds it and at least one can be read at once: an archived copy is not a working copy |
| Two remotes changed the same file outside Vaulthalla (transparent vaults, after the first version) | Each pass resolves its remote against the local vault under the conflict policy, in pass order. The second pass sees the first's result as the local side |
| A remote is unreachable | Its pass fails and reports; the others carry on. Its backlog is its own |
| Provider differences | Reported per remote: events (AWS, R2 only), conditional writes (not B2), provider versioning (not R2). A feature that needs a capability is offered per remote |
| Putting back what is missing or damaged | Applies to each remote: each encrypted bucket is made to hold the vault's files |
| Cost | Estimates, budgets, usage and the price guard are per remote |
| File recovery | The vault's recovery policy stays one policy. Provider versioning mode and retention move to the remote, because they are facts about a bucket |

### What is refused in the first version

- More than four remotes per vault.
- Transparent and `path_v0` vaults with more than one remote.
- Remotes with different layouts or different `encrypt_upstream`.
- Two remotes of one vault pointing at the same bucket, and a bucket that already holds another vault.
- A bucket-replicated vault (`vh vault join`) with more than one remote: several writers and several buckets at once
  is not designed.

## With a server mirror

A vault's remotes are shared vault settings, and the core runs all of them (`design/peers/mirror.md`). Giving each
remote its own owning server is possible later and is not designed here.

## Invariants (each gets a test)

1. With one remote, behaviour and bucket contents are what they were before migration 203.
2. A local copy is never released while a remote lacks the object, or while every copy is archived.
3. Removing a remote never deletes a file's last copy.
4. One remote's failure never blocks another remote's pass or a local write.
5. Every remote's manifest chain alone, with the keys, reconstructs the vault.
6. No two remotes of any vault, and no two vaults, are bound to the same bucket.
