# Opaque vaults (#553, epic #552)

A vault this node hosts as ciphertext only, for a key owner elsewhere (a server core or a Vaulthalla Desktop). No usable
keys, no names, no paths, almost no function. The design is `design/encryption/04-opaque-vaults.md`, which
replaced the sealed-vault spec (none of its terms apply); its §2 holds the settled terms (#555).
This file covers server #553: the kind, the store, the gate (slice 1, PR #569) and the CLI, ws and console read-outs
and dump (slice 2); and #554 slice A, the receiving side's store (migration 185: any first generation, retention and
pruning, owner reads, receive outside the vault's lock). An accepted opaque copy offer (#554 slice B+C,
`opaque-mirror.md`) creates one, empty. Its objects and manifests travel over the object lane (#554 slice D,
`opaque-mirror.md` "The object lane"), sent by the core's publisher (#554 slice E, `opaque-mirror.md` "The publisher"),
and are read back by the owner's recovery, over the lane or from a dump (#554 slice F, `opaque-mirror.md` "Recovery").
Ending a copy closes or removes it (#554 slice G1, `opaque-mirror.md` "Ending a copy").

## Tables (migrations 184, 185)

- `vault.type = 'opaque'` (the vault-variant marker, as `'s3'` is with its `s3` row). `vault.name` is the public display
  name, `vault.uid` the owner's vault uid (unique: a node can't hold the same vault as opaque and as its own),
  `vault.mount_point` the backing directory alias (derived from the uid, not the name), `owner_id` NULL. The kind never
  changes (trigger `vh_opaque_vault_kind_fixed`).
- `opaque_vault`: `owner_node_id`, `owner_key_fingerprint` (both as the owner states them), `head_generation` (NULL
  until the first), `retention_owner` (the generations the owner wants kept, 1..1000; the effective number is not
  stored). Only for a vault of type opaque (`vh_opaque_vault_subtype`). Rows from before 185 (dev databases only) took
  5. `closed_at` (migration 190): its link ended and the ciphertext is kept for this node's operator (`Store::close`).
- `opaque_manifest_generation`: `(vault_id, generation)`, `parent_hash` (CHECK `generation > 1 OR parent_hash IS
  NULL`, constraint `opaque_manifest_generation_first_parent`: generation 1 never has one, a first generation past 1
  may or may not), `ciphertext_hash`, `size_bytes`, `received_at`. Only the retained generations have rows.
- `opaque_object`: `(vault_id, object_id UUID)`, `seq` (the owner's sequence number, not unique), `size_bytes`,
  `ciphertext_hash`, `generation` (NULL while staged; the generation that introduced it, plain data since 185: no FK,
  it may name a pruned generation; CHECK >= 1), `stored_at`. Index `(vault_id, seq)`.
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

- Owner instructions, each refused unless `callerNodeId` is the recorded `owner_node_id` (`opaque_owner_mismatch`,
  checked before anything else, busy included):
  `create` (display name 1..100, node id 1..64 and fingerprint 1..128 printable, `retention` 1..1000 required;
  `opaque_vault_uid_taken`), `putObject` (exact size and hash or `opaque_size_mismatch` / `opaque_hash_mismatch`; same
  facts again: `AlreadyHeld`, reading nothing; the id with other facts: `opaque_object_conflict`, objects never
  change), `commitGeneration`, `setRetention(keep)` (returns `Retention{owner, effective}`; audited
  `opaque.vault.retention`), `applyDeletion` (returns deleted and unknown ids; the only path that deletes objects).
- Generation rule (#554, Cooper 2026-12-08): a vault with no head takes any number (generation 1 never with a parent;
  a later first one with or without, the parent recorded unverified); then only head + 1 stating the head's hash.
  `GenerationRefused` (code `opaque_generation_refused`, `reason` replay | conflict | out_of_order | stale, `head`,
  `head_hash`): replay = a number this node has with the same bytes; conflict = same number other bytes, or next
  number with another parent or none; out_of_order = a gap past head + 1; stale = older than the head and not held
  (pruned, or before the first generation held). Introduced objects must be staged (`opaque_objects_not_staged`).
  Checked before any byte is read and again at the publish step; commit = file into place, then one transaction under
  the `opaque_vault` row lock re-checking the head and deleting the rows of all but the newest min(owner, ceiling)
  generations; then their files go (a failed unlink is logged and left).
- Retention: the owner states a number per vault (`Create::retention`, `setRetention`); this node's ceiling is
  `config.yaml vaults.opaque.max_retained_generations` (`config::VaultsOpaqueConfig`, default 5, 1..1000, docs
  `docs/reference/configuration.md` "Opaque Vaults"; `retentionCeiling()`). The effective number is never stored: it is
  min(`retention_owner`, the ceiling as `config::Registry` holds it now), computed in every read-out (`Record` and
  `Readout`, so ops, CLI, ws and console) and at every prune, so it can't go stale. The ceiling is read from
  `config.yaml` at startup (not the settings API); when it changes in the registry, the next read-out shows the new
  number, and generations beyond a lowered one are pruned at the next commit or `setRetention` (which prunes at once),
  never by a read-out. A raised ceiling never brings back a pruned generation.
  Pruning never touches an object: the owner's deletion is still the only way one goes (the owner deletes only objects
  no retained generation names: the publisher, `opaque-mirror.md`).
- **Invariant: nothing on this node sweeps or deletes an object, staged or committed.** Only the owner's deletion
  instruction (`applyDeletion`) removes one, and removing the hosted opaque vault as a whole (`Store::remove`, #554 G1:
  the key owner's end with remove, its operator's `vh mirror opaque remove`, or a withdrawn offer's empty copy). Commits, pruning past the retention, a lowered retention and dumps never do. The publisher relies on it: a large
  first upload leaves objects staged until later generations introduce them
  (`OpaqueVaultDbTest.AStagedObjectStaysUntilTheOwnersDeletionWhateverElseHappens`). A future sweep of staged objects
  would have to coordinate with the owner first.
- The host can't tell whether a generation's manifest names objects it does not hold (it can't read the manifest):
  a generation is complete only as far as its owner sent it (`opaque-mirror.md`, "The publisher", incomplete
  generations).
- Locking (#554): bytes are received into `.staging/` and verified holding nothing; only the publish step (re-check,
  rename, row) takes the vault's write turn (`Turns` in Store.cpp: one write at a time per vault in this process, the
  row lock across processes). A dump takes the vault for its whole duration (recorded decision); from the moment it
  asks, owner writes are refused with `opaque_vault_busy` (before reading any byte, or at their publish step), never
  queued; the dump waits only for a publish step in progress. A concurrent put of the same id finds it held at its
  publish step: `AlreadyHeld`, its staged copy removed.
- Owner reads (its recovery), owner-checked, never waiting on writes or dumps: `readObject` / `readGeneration`
  (`std::optional<ByteRange>{offset, length?}` into a `ReadSink{begin(ReadStart{size, hash, offset, length}), write}`;
  a range starting past the end `opaque_range_not_satisfiable`, one ending past it is cut; not held (never, deleted,
  pruned) `ops::NotFound`; held file of another size `opaque_bytes_damaged`, nothing sent; bytes not re-hashed: the
  owner checks them; an open fd outlives a concurrent prune or deletion), `listObjects(after cursor {seq, id}, limit
  1..10000)` (by seq then id; `next` set when the page is full), `listGenerations` (retained, oldest first).
- Read-outs: `record`, `readout(s)` (display name, uid, key owner, storage bytes = objects + manifests, object and
  staged counts, last generation with `received_at`, `closed_at`), `objects`, `generations`.
- Ending (#554 G1, this node's own decisions): `close(vault)` (idempotent; every owner instruction and read is refused
  `opaque_vault_closed` from then on, for everyone; audited `opaque.vault.close`) and `remove(vault)` (under a write
  turn: `opaque_vault_busy` during a dump; the rows in one transaction under the row lock, then the gate's `retired`,
  then the backing directory through `vault::retention::removeVaultDirectory`; audited `opaque.vault.remove` with
  counts). `vh vault delete` on an opaque vault is refused `opaque_vault` naming `vh mirror opaque remove`.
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
- Logs and audit (`opaque.vault.create`, `opaque.vault.retention`, `opaque.objects.delete`) name object ids and
  generation numbers only.

`ops::opaque_vaults` (`core/include/ops/OpaqueVaults.hpp`): `list`, `get`, `dump(actor, vault, sink)` for super
admins, or (#554, product owner 2026-12-09, migration 197) an admin whose role holds `admin.mirror.dump_opaque` (bit 3
of `admin_role.mirror_permissions`, `MirrorPermissions::DumpOpaque`, seeded only on super_admin through
`Mirror::Full()`; shown as "Dump opaque vaults" in the role editor's catalog), an authorizing account; on this node
only (the dump has no ws command and no link reaches it; list/get also answer ws `vault.opaque.*` to the same people);
`get`/`list` fill `Readout.discard_at` (retention, `opaque-mirror.md`); `dump` also refuses an agent (`auth::stepup::Scope` channel Agent); audited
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
  with the vault key handlers), effect read; models `OpaqueVaultReadout` (with `retention {owner, effective}`),
  `OpaqueVaultKeyOwner`, `OpaqueVaultGeneration`, `OpaqueVaultRetention` (`core/usage/src/contract/models/opaque.cpp`, checked by `ContractModels.OpaqueVaults`). No
  ws dump: no streamed-download lane exists on ws, and the console has no business carrying the ciphertext.
- Console: `web/src/features/vaults/opaque/` (`HostedOpaqueVaults.tsx`, `next/dynamic` from `VaultsPage` for super
  admins, hidden when there are none; every sentence in `copy.ts`, in spec 04 §2's terms; pure `model.ts` +
  `model.test.ts`). It shows the read-outs and the CLI dump command; nothing links into an opaque vault, and since the
  vault lists leave them out, no other page can reach one. `/health/storage` has an "Opaque vaults" tile only while
  `opaque_vault_count` > 0 (`hostsOpaqueVaults` in the opaque `model.ts`).

Tests: `OpaqueDumpArchive.*` (DB-free, `test_opaque_dump_archive.cpp`: header fields, octal/base-256 sizes),
`OpaqueVaultDbTest.*` (`core/tests/unit/test_opaque_vault_db.cpp`: the store, the archive via
`core/tests/helpers/ustar.hpp`; #554: any first generation, retention and pruning with a `Ceiling` guard on the config,
owner reads and paging, busy during a dump with the dump's sink as the hook and transfers with a `HookedBuffer` stream
that runs a dump and other writes mid-transfer), `OpaqueVaultReadoutsDbTest.*` (`test_opaque_vault_readouts_db.cpp`: CLI, ws, the
dump over a socketpair, refusals, MCP, storage totals), `CliTransferProtocol.TheClientPlansTheLocalSideLikeTheDaemonParses`.

## Decisions

- A dump holds the vault for its whole duration, bounded by the CLI socket's send timeout (a stalled reader ends it).
  Kept with #554 (recorded decision): owner writes meanwhile get `opaque_vault_busy` and retry, rather than waiting.
- Removing a hosted opaque vault is `vh mirror opaque remove` (#554 G1), never `vh vault delete`.
- The read-outs are readable by agents (MCP) and read-scoped devices by design: display name, owner node id and key
  fingerprint are not secrets. Only the dump refuses agents (and is excluded from the MCP catalog).
- The archive's member headers (`vault/opaque/Ustar.hpp`, `OpaqueDumpArchive.*`) were checked on a real dump (two
  generations, a zero-length object) with GNU tar 1.35 (`tar --warning=all -tvf`, `tar -xf`, byte comparison) and
  Python 3.12 `tarfile` (`errorlevel=2`, list and `extractall(filter="data")`), and a sparse archive with an
  8 GiB + 5 member (base-256 size) with both, on 2026-12-08. The user guide is `docs/mirroring/opaque-copies.md`
  (#554 slice H, published with the release); the CLI reference (`docs/cli/vault.md`, `vh vault opaque`) stays.

## Not built (later slices)

- The owner side of retention is carried by the offer handshake (#554 B+C): `vaults.opaque.retained_generations`
  (default 5) or the offer's `--retention`, passed to `Store::create` as `Create::retention` on accept.
- Transport: Desktop ws
  commands (Desktop #152), relay to a provider or another opaque node. The mirror link's offer handshake (#554 B+C,
  `.claude/context/opaque-mirror.md`) is the first production caller of `Store::create`: an accepted offer creates an
  empty opaque vault whose key owner is the linked server's peer row and whose fingerprint was checked against its
  pinned keys.
- Quotas or space checks on puts, a sweep of
  unrecorded files left by a crash between rename and row or a failed unlink of a pruned manifest.
- No cryptography: this node never encrypts or decrypts and holds no usable keys (the key owner's recovery envelopes
  are objects to it like any other).
