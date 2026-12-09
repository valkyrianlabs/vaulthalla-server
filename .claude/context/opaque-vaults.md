# Opaque vaults (#553, epic #552)

A vault this node hosts as ciphertext only, for a key owner elsewhere (a server core or a Vaulthalla Desktop). No keys,
no names, no paths, almost no function. `design/encryption/04-sealed-vaults.md` is superseded: none of its terms apply.
This file covers server #553: the kind, the store, the gate (slice 1, PR #569) and the CLI, ws and console read-outs
and dump (slice 2). Nothing creates an opaque vault in production yet.

## Tables (migration 184)

- `vault.type = 'opaque'` (the vault-variant marker, as `'s3'` is with its `s3` row). `vault.name` is the public display
  name, `vault.uid` the owner's vault uid (unique: a node can't hold the same vault as opaque and as its own),
  `vault.mount_point` the backing directory alias (derived from the uid, not the name), `owner_id` NULL. The kind never
  changes (trigger `vh_opaque_vault_kind_fixed`).
- `opaque_vault`: `owner_node_id`, `owner_key_fingerprint` (both as the owner states them), `head_generation` (NULL
  until the first). Only for a vault of type opaque (`vh_opaque_vault_subtype`).
- `opaque_manifest_generation`: `(vault_id, generation)`, `parent_hash` (NULL exactly for generation 1),
  `ciphertext_hash`, `size_bytes`, `received_at`.
- `opaque_object`: `(vault_id, object_id UUID)`, `seq` (the owner's sequence number), `size_bytes`, `ciphertext_hash`,
  `generation` (NULL while staged; FK to the generation that introduced it), `stored_at`. Index `(vault_id, seq)`.
- Hashes: BLAKE2b-256 of the ciphertext, lower-case hex (`crypto::hash::blake2bFd`, the opaque layout's content hash).
- Backstop `vh_opaque_vault_backstop`: BEFORE INSERT OR UPDATE OF vault_id on fs_entry, files_trashed, vault_keys,
  vault_keys_trashed, sync, s3, s3_gateway_bucket, share_link refuses an opaque vault (`opaque_vault: ...`).

Bytes: `<backing root>/<mount_point>/objects/<object id base32>`, `manifests/<generation>`, `.staging/` (received
there, verified, renamed into place). Written once with O_EXCL, never in place.

## The gate (`core/include/vault/opaque/Gate.hpp`)

One typed refusal, `vault::opaque::Refused` (an `ops::Refused`, code `opaque_vault`, `vault_id`): ws `{code:
"opaque_vault"}`, CLI exit 77 (`protocols/shell/Router.cpp`: any failing command that raised it on its thread, whatever
the handler printed; `takeRaisedOnThisThread`), HTTP 403 (`handler::errorFor`, `http::Router`), FUSE EPERM
(`fuse/Bridge.cpp` `errnoFrom`, setattr). In-memory set of opaque vault ids (one atomic load while none): loaded in
`wireStorage()` before engines, published by `Store::create`, reset by `db_suite.hpp` `resetIdKeyedState`.

Applied centrally, not per command:
- `db::query::vault::Vault`: `getVault(id)` and `getVault(name, owner)` raise it; `listVaults`, `listLiveVaults`,
  `listUserVaults` leave opaque vaults out; `upsertVault` refuses one. So nothing that enumerates vaults sees it
  (storage engines, FUSE root, sync controller, stats, key rotation/export sweeps, layout/format conversions, the S3
  gateway's and console's lists, accessible vaults).
- `storage::Manager::getEngine(id)`: no engine ever exists for one; the miss path raises it. Covers file listing and
  reads, uploads, previews and downloads (`http::access`), ws `fs.*`, `vh fs`, the S3 gateway, shares, sync triggers.
- `rbac::resolver::Vault::hasByRbac`: raises it before any shortcut (super admins included), by `vault_id` or entry.
- Two raw enumerations outside the vault query layer exclude `type = 'opaque'`: `db::query::cloud::CloudStorage::
  candidates` (managed storage) and `db::query::mirror::MirrorStart::mirrorEveryVaultCandidates`.

## The store (`core/include/vault/opaque/Store.hpp`, trusted, beneath ops)

- Owner instructions, each refused unless `callerNodeId` is the recorded `owner_node_id` (`opaque_owner_mismatch`):
  `create` (display name 1..100, node id 1..64 and fingerprint 1..128 printable; `opaque_vault_uid_taken`),
  `putObject` (exact size and hash or `opaque_size_mismatch` / `opaque_hash_mismatch`; same facts again: `AlreadyHeld`;
  the id with other facts: `opaque_object_conflict`, objects never change), `commitGeneration`, `applyDeletion`
  (returns deleted and unknown ids; the only path that deletes objects).
- Generation rule: empty vault takes generation 1 with no parent; otherwise head + 1 stating the head's hash.
  `GenerationRefused` (code `opaque_generation_refused`, `reason` replay | conflict | out_of_order, `head`,
  `head_hash`): replay = a number this node has with the same bytes; conflict = same number other bytes, or next
  number with another parent; out_of_order = a gap. Introduced objects must be staged (`opaque_objects_not_staged`).
  Commit = file into place, then one transaction under the `opaque_vault` row lock re-checking the head.
- Read-outs: `record`, `readout(s)` (display name, uid, key owner, storage bytes = objects + manifests, object and
  staged counts, last generation with `received_at`), `objects`, `generations`.
- Dump: `dump(vault, DumpSink)` streams one POSIX ustar archive (`vault/opaque/Ustar.hpp`; base-256 sizes past 8 GiB) and writes nothing on this
  host: `begin(size)` once with the exact length, then `write(bytes)` pieces; a throwing sink abandons it. Members, all
  under `opaque-vault-<uid base32>/` (`dumpRootName`): `objects/<id>`, `manifests/<generation>`, then `vault.json`
  (type `vh.opaque.dump`, v 1: uid, display name, key owner, head, `dumped_at`, every object's and generation's facts
  with a `damaged` flag). Sizes come from a stat of each held file under the vault mutex; a missing file is left out,
  bytes are hashed as they stream (`crypto::hash::Blake2bStream`) and a short read is zero-filled, all marked
  damaged. The index's length is reserved with every flag false (the longest) and padded with spaces before its
  newline. `readDump(dir)` reads the extracted top directory with no database and checks every file.
- `hostedTotals()` (vault count, object + manifest bytes; `Opaque::totals`): `stats::model::StorageBackendStats::
  snapshot()` puts them in `opaque_vault_count` / `opaque_storage_bytes` (null for `snapshotForVault` or when the
  database can't say). `stats::model::addOpaqueVaultFigures` gives the dashboard storage card metrics `opaque` /
  `opaque_bytes` only while at least one is hosted (none at zero or unknown) and raises `system.storage.no_vaults`
  only with neither backends nor opaque vaults (`DashboardOpaqueFigures.*`). `vh status` reads no vaults; `vh health` is the cards'
  findings.
- Writes of one vault serialize on a process mutex; logs and audit (`opaque.vault.create`, `opaque.objects.delete`)
  name object ids and generation numbers only.

`ops::opaque_vaults` (`core/include/ops/OpaqueVaults.hpp`): `list`, `get`, `dump(actor, vault, sink)` for super
admins (an authorizing account); `dump` also refuses an agent (`auth::stepup::Scope` channel Agent); audited
`opaque.vault.dump` with `completed` true or false (an abandoned stream is recorded too).

## Surfaces (slice 2)

- CLI `vh vault opaque list | info <vault> | dump <vault> <dest|->` (`core/usage/src/usages/vault.cpp`,
  `core/src/protocols/shell/commands/vault/opaque.cpp`). `<vault>` is the vault id. list/info: `--json` gives the
  `Readout` JSON (`{"opaque_vaults": [...]}`, `{"opaque_vault": {...}}`); refusals exit 2. dump: the transfer frames of
  `vh fs get` (`protocols/shell/Transfer.hpp`; `planLocal` knows `vault|v opaque dump`), gathered into data frames of
  at most `kChunkBytes`; exits 77 denied (agent too), 66 not an opaque vault, 64 usage or an old client, 75 client
  gone; damaged members exit 0 with a stderr line. MCP: `vault opaque dump` is excluded (`usage/src/mcp/Catalog.cpp`);
  list/info stay readable.
- ws `vault.opaque.list` (session only) and `vault.opaque.get {vault_id}` (`handler/vault/Opaque.cpp`, registered
  with the vault key handlers), effect read; models `OpaqueVaultReadout`, `OpaqueVaultKeyOwner`,
  `OpaqueVaultGeneration` (`core/usage/src/contract/models/opaque.cpp`, checked by `ContractModels.OpaqueVaults`). No
  ws dump: no streamed-download lane exists on ws, and the console has no business carrying the ciphertext.
- Console: `web/src/features/vaults/opaque/` (`HostedOpaqueVaults.tsx`, `next/dynamic` from `VaultsPage` for super
  admins, hidden when there are none; every sentence in `copy.ts` so #555 renames in one pass; pure `model.ts` +
  `model.test.ts`). It shows the read-outs and the CLI dump command; nothing links into an opaque vault, and since the
  vault lists leave them out, no other page can reach one. `/health/storage` has an "Opaque vaults" tile only while
  `opaque_vault_count` > 0 (`hostsOpaqueVaults` in the opaque `model.ts`).

Tests: `OpaqueDumpArchive.*` (DB-free, `test_opaque_dump_archive.cpp`: header fields, octal/base-256 sizes),
`OpaqueVaultDbTest.*` (`core/tests/unit/test_opaque_vault_db.cpp`: the store, the archive via
`core/tests/helpers/ustar.hpp`), `OpaqueVaultReadoutsDbTest.*` (`test_opaque_vault_readouts_db.cpp`: CLI, ws, the
dump over a socketpair, refusals, MCP, storage totals), `CliTransferProtocol.TheClientPlansTheLocalSideLikeTheDaemonParses`.

## Decisions

- A dump holds the vault's write mutex for its whole duration, bounded by the CLI socket's send timeout (a stalled
  reader ends it). Accepted for now; to be revisited when #554 brings concurrent owner writes.
- Removing a hosted opaque vault is not built; it comes with link teardown in #554.
- The read-outs are readable by agents (MCP) and read-scoped devices by design: display name, owner node id and key
  fingerprint are not secrets. Only the dump refuses agents (and is excluded from the MCP catalog).
- The archive's member headers (`vault/opaque/Ustar.hpp`, `OpaqueDumpArchive.*`) were checked on a real dump (two
  generations, a zero-length object) with GNU tar 1.35 (`tar --warning=all -tvf`, `tar -xf`, byte comparison) and
  Python 3.12 `tarfile` (`errorlevel=2`, list and `extractall(filter="data")`), and a sparse archive with an
  8 GiB + 5 member (base-256 size) with both, on 2026-12-08. No user guide page until #554 makes opaque vaults
  reachable; the CLI reference (`docs/cli/vault.md`, `vh vault opaque`) stays.

## Not built (later slices)

- #554, decided by Cooper on 2026-12-08: a hosting node accepts any number as the first generation it holds, then only
  head + 1 (today's store requires generation 1 first). Old generations are pruned to a retention the key owner states
  (global default 5 in its config.yaml, optional per-link override), capped by the hosting node's own ceiling in its
  config.yaml; both sides see the effective number.
- Transport: mirror-link messages (#554), Desktop ws commands (Desktop #152), relay to a provider or another opaque
  node. So who may create an opaque vault, and how the owner is authenticated, is decided there.
- User-facing naming (#555): "opaque vault" is the working term everywhere.
- Pruning old manifest generations (see the #554 decision above), removing a hosted opaque vault as a whole (with
  link teardown in #554), quotas or space checks on puts, a sweep of unrecorded files left by a crash between rename
  and row.
- No cryptography: this node never encrypts, decrypts or holds keys.
