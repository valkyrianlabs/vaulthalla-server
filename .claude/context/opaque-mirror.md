# Opaque copies: the offer handshake, the object lane and the publisher (#554 slices B+C, D and E, epic #552)

A server that owns a vault's keys (the **core**) offers the vault to a linked server (the **host**), which will hold it
as ciphertext only, as an opaque vault (`.claude/context/opaque-vaults.md`). This slice is the permission and the
handshake: after it, an accepted offer leaves an **empty** opaque vault on the host and a `linked` row on both servers.
Slice D adds the object lane the bytes travel on ("The object lane" below); slice E the publisher that sends them ("The
publisher"). Plan of record: the last comment on #554 (slices A to H).

## Tables (migration 186)

- `opaque_link`: one row per offer on each server, `side` core | host, sharing `link_uid` (the `mirror_offer` pattern of
  163). `vault_uid` (same on both), `vault_id` (core: the vault; host: the opaque vault created on accept),
  `display_name` (1..100), `size_bytes` (at the offer; the host's space check), `retention` (the manifest generations
  the owner asks the host to keep) and `retention_override` (core: given for this link), `owner_node_id`,
  `owner_key_fingerprint` (64 hex), `state`, `notify` (the other server not told yet), reason/detail, started_by,
  decided_by, attempts/last_error, `expires_at` (7 days), `linked_at`, `finished_at`. States: core offered | linked |
  declined | cancelled | expired | failed; host pending | linked | declined | cancelled | expired | failed.
  `finished_at` is set exactly for the finished states (linked is open). One open row per (vault_uid, peer_id, side).
  Finished rows are swept after 30 days; linked rows stay.
- `admin.mirror.offer_opaque`: bit 2 of `admin_role.mirror_permissions` (`rbac/permission/admin/Mirror.hpp`
  `MirrorPermissions::OfferOpaque`), super_admin only among the built-in roles.
- Retention: the owner's number (the offer's `--retention`, else `vaults.opaque.retained_generations`) is on both
  `opaque_link` rows and is passed to `vault::opaque::Store::create` as `Create::retention` on accept; the host's
  read-outs show it with the effective number, the smaller of it and `vaults.opaque.max_retained_generations` (slice A).

## The choke point (`core/include/mirror/opaque/Wire.hpp`)

Every opaque link message goes through `wire::build` (sending; std::logic_error for anything outside the allowlist),
`wire::parse` (arriving; ops::Invalid naming the member) and `wire::reply` (a handler's answer), each against a per-command
member allowlist of kinds: LinkUid, VaultUid, DisplayName (the one free text), Fingerprint, Code ([a-z0-9_.]{1,48}),
Count, Retention (1..1000), Flag. `wire::request` sends through the transport seam (`setTransportForTesting`: request,
upSince, supports) and `setCaptureForTesting` sees every message sent, received and answered. Later slices add their
commands and members here, never a payload of their own.

- `peer.opaque.offer` (core -> host): link_uid, vault_uid, display_name, size_bytes, retention, key_fingerprint,
  boundary (`opaque.v1`: the host holds ciphertext, sizes, hashes, display name, owner node id and key fingerprint; never
  keys, names or paths). Reply: link_uid, state.
- `peer.opaque.answer` (host -> core): link_uid, decision accepted | declined, reason (code). Reply: state.
- `peer.opaque.cancel` (either way, before acceptance; expiry is reason `offer_expired`): link_uid, vault_uid, reason.
  Reply: cancelled, state.
- The publisher's (slice E; host handlers `mirror/opaque/Hosted.hpp`), core -> host, each naming `vault_uid`:
  `peer.opaque.objects` (after_seq + after_id, limit 1..1000; reply objects [{id, seq, size, hash, generation?}],
  next_seq/next_id), `peer.opaque.generations` (reply generations [{generation, hash, size, parent_hash?}], retention,
  effective), `peer.opaque.delete` (ids 1..1000; reply deleted, unknown), `peer.opaque.retention` (retention; reply
  retention, effective). Kinds ObjectId, Hash, IdList, ObjectList, GenerationList (records of exactly their members,
  at most `kMaxListEntries` = 1000). `wire::parseReply` checks what comes back against the reply allowlist.
- `Router::isPeerWireCommand` admits exactly these seven (fail closed; `OpaqueMirrorWire.EveryCommandIsAPeerWireCommand`).

## The protocol (`core/include/mirror/opaque/Offer.hpp`, `core/src/mirror/opaque/Offer.cpp`)

- Core preconditions (`checkVault`, typed refusals): not_found, `opaque_not_key_owner` (an opaque vault, or a copy held
  here for another server), vault_pending_deletion, vault_unavailable, `opaque_already_held` (keyed mirror core row or
  active keyed start with that peer, or an open opaque row with it), legacy_content (`RemoteAttach::legacyContent`, the
  encrypted upstream's precondition), peer_not_linked, peer_link_down, `opaque_not_supported`.
- Capability: `peer.hello` carries `features` (`peer::ownFeatures()`, `peer::kFeatureOpaqueCopy` = `opaque_copy`), kept
  per connection and in `peer::Health::features`; an offer to a server whose hello does not name it is refused. No
  fallback.
- Host on receipt: owner node id = the authenticated peer row's `node_id` (no payload member could name one); the
  fingerprint must be SHA-256 of one of the peer row's pinned `attest_public_keys` (`opaque_fingerprint_mismatch`);
  unknown boundary `opaque_boundary_unknown`; `opaque_vault_exists` (a vault with the uid here, or another peer's open
  offer of it); `opaque_no_space`. A refusal stores the row declined and answers it. Otherwise `pending`, never accepted
  on its own (the keyed mirror's `peer.accept_vaults` is not read). The same peer offering the same vault again
  supersedes a pending row.
- Accept (host super admin): checked again under `stepMutex()`, then `vault::opaque::create` with owner = the peer
  row's node id and the checked fingerprint, row `linked`, the core told. Decline: `declined`, the core told.
- Cancel (core): `offered` -> cancelled, told; a `linked` row is refused `opaque_copy_held` (teardown is slice G).
- Fingerprint: `fingerprintOf(key)` = SHA-256 hex; `ownFingerprint()` of `vault::attestation::currentPublicKey()`.
- `refuseIfLinked(vault)` (`opaque_link_exists`): called first by `mirror::switching` `switchBegin` (both the core's
  own request and the mirror's peer.mirror.switch.request) and `mirror::takeover::take`. `mirror::start::offerVault`
  refuses `opaque_already_held` for a peer that holds or is offered an opaque copy.
- `Offers` (the service): driven by `mirror::start::Service::tick` (no runtime service of its own): ends open rows of
  unlinked peers (cancelled, reason unlinked) and drops their notices, expires, sweeps, then tells what `notify` says,
  retrying after 5 s; an offer the host refuses as a message (invalid, denied, unauthorized, not_found) fails.
- Audit: opaque.mirror.offer, .accept, .decline, .cancel, .linked (ids and numbers only, never the display name).

## Surfaces

- `ops::opaque_mirrors` (`core/include/ops/OpaqueMirrors.hpp`): offer, cancel, status (core rows of a vault), list (both
  sides), pending, accept, decline, mayOffer, toJson (with `boundary`). Who: offer/cancel the vault's owner, a super
  admin, or `admin.mirror.offer_opaque` with the vault's admin Edit and `vault.roles.assign` with the peer as the target
  subject; status the same without the peer; pending/accept/decline/list super admins. `peer_policy::requirePerson`:
  never an agent, scoped or relayed device. Offer takes the keys step-up in the console, bound to the vault
  (`mirror.opaque.offer:<vault>`), after the preconditions: the same exposure class and the same mechanism as
  `vault.remote.attach` (the vault's ciphertext, later its recovery-wrapped keys, leave this node). The CLI on the host
  socket asks none, as for every step-up.
- ws `mirror.opaque.offer|cancel|get|list|pending|accept|decline` (`handler/OpaqueMirrors.cpp`), contract
  `core/usage/src/contract/ws/mirror_opaque.cpp`, models `OpaqueMirrorLink`, `OpaqueCopyBoundary`
  (`models/opaque.cpp`).
- CLI `vh mirror opaque offer <vault> --to <server> [--retention N] | cancel <link> | info <vault> | list | pending |
  accept <link> | decline <link>` (`usages/mirror.cpp`, `commands/mirror.cpp` `handleOpaque`). MCP: excluded with all
  of `vh mirror`.
- Config `vaults.opaque.retained_generations` (default 5, 1..1000; `VaultsOpaqueConfig`).
- Console: `web/src/features/mirrors/opaque/` (`OpaqueCopiesPanel.tsx`, `next/dynamic` on the Mirrors page, shown
  only while a row is open; `copy.ts` holds every sentence for #555; pure `model.ts` + `model.test.ts`). Offering is
  CLI-only for now. The role editor groups `admin.mirror.*` as "Mirrored vaults".

Tests: `OpaqueMirrorWire.*` (DB-free, `test_opaque_mirror_wire.cpp`), `OpaqueMirrorOfferDbTest.*`
(`test_opaque_mirror_offer_db.cpp`: both ends in one database through the transport seam, vault uids mapped),
`SqlDeployerHistoryDb.OpaqueMirrorOfferMigration186*`, `PeerRouting.*`, `UsageContract.*`, `StepUpContract.*`.

## The object lane (#554 slice D)

How ciphertext moves between a key-owning core and the linked server hosting its opaque copy. Host half
`protocols/device/PeerOpaque.{hpp,cpp}` (`peer_opaque::isTarget|serve|put`, `BodyStream`); addresses, facts, the status
table and the client in `peer/OpaqueClient.{hpp,cpp}` (`vh::peer::opaque`). No new cryptography: the keyed sealed
lane's listener, TLS 1.3 pin and per-peer connection tracking, unchanged.
- **Addresses:** `/peer/opaque/<vault uid>/o/<object id>` and `/peer/opaque/<vault uid>/m/<generation>` (uid and id
  canonical lower-case base32, generation decimal 1..INT64_MAX, no leading zero; anything else 400 `invalid`).
  `device::Listener` hands `/peer/opaque/...` only to a linked key (anyone else 404), the HTTP session
  (`Session::handle_peer_opaque[_put]`) serves it next to `/peer/object`; unlinking closes it (`peer_object::track`).
- **Who:** the caller is the connection's `peer` row as it is now (revoked or key replaced: 403 `peer_revoked`); the
  vault is `Store::find(uid)` (`db::query::vault::Opaque::idByUid`: live, type opaque); unless its `owner_node_id` is
  the row's `node_id` and its `owner_key_fingerprint` is of an attestation key pinned in the row
  (`mirror::opaque::isPinnedFingerprint`, the offer handshake's check and `fingerprintOf`, `mirror/opaque/Offer.hpp`),
  404 `not_found` with byte-identical answers for another caller, the owner's node id from another key (one warn
  line: vault id and peer id), an unknown uid and a non-opaque vault (the store's own `opaque_owner_mismatch` maps
  there too). The store's messages (they name local vault ids) never
  cross: each code has a fixed message, and refusals repeat the code in `X-VH-Code` (HEAD has no body).
- **GET/HEAD:** `Store::openObject|openGeneration` (owner-checked, size checked: `HeldFile`, a descriptor that outlives
  a prune) through `handler::serve`: ETag = quoted BLAKE2b-256, one range, If-Range, 416, no-store; `X-VH-Seq` on an
  object, `X-VH-Parent-Hash` on a generation that has one. Missing 404 `opaque_not_held` (only the owner gets this far),
  damaged 500 `opaque_bytes_damaged`.
- **PUT:** facts in headers: `X-VH-Size` (= Content-Length for an object), `X-VH-Content-Hash`, `X-VH-Seq` (object),
  `X-VH-Parent-Hash` (generation, optional), `X-VH-Introduces-Length` (generation: the body starts with that many bytes
  of JSON array of introduced ids, at most 32 MiB, then the manifest; Content-Length = list + size). The store reads
  the body through a `BodyStream` pulling straight from the socket into its staging (never a whole object in memory);
  the first pull sends `100 Continue`, and the client (`Expect: 100-continue`) sends no byte before it, so answers
  decided first (refusals, an object already held, a replayed generation via `Store::checkGeneration`, which runs the
  pre-byte checks with `introduces` empty) arrive before any body. A failed pull drops the connection unanswered.
  Object: 201 `{"outcome":"stored"}` / 200 `{"outcome":"already_held"}`; generation: 201 `{generation, hash, size}`.
  One request per connection (Connection: close), as the sealed lane.
- **Status table** (`peer::opaque::mappings()`, both halves): not_found 404, peer_revoked 403, invalid 400,
  method_not_allowed 405, too_large 413, internal 500 → Refused; opaque_not_held 404 → NotHeld; size/hash mismatch 422
  → Mismatch; object conflict 409 → Conflict; generation refused 409 (`reason`, `head`, `head_hash` in the body) →
  GenerationRefused; objects not staged 409 → NotStaged; opaque_vault_busy 503 + `Retry-After: 30` → Busy; range 416
  → RangeNotSatisfiable; bytes damaged 500 → Damaged.
- **Client:** `putObject`, `putGeneration`, `head`, `get` (resume: `offset` + `expected_hash` → Range + If-Range; an
  answer for other bytes is refused before its body; offset at the expected size is Complete without a request) over
  `Transport` (the seam): `HttpTransport` calls `peer::object::exchange` (added beside the keyed `fetch`/`put`, which are
  unchanged: same dial, pin, slices, deadline; Expect/100 Continue for bodies). Callers hold a `peer::Transfers` slot.
- **Not on the lane:** list objects, list generations, delete objects, set retention. The keyed design carries every
  instruction on the link's ws (`peer.mirror.*`) and only bytes on HTTP, so these are the publisher's `peer.opaque.*`
  commands.
- Tests: `OpaqueLaneAddress.*`, `OpaqueLaneMapping.*`, `OpaqueLaneClient.*` (DB-free, `test_opaque_lane.cpp`, scripted
  transport) and `OpaqueLaneDbTest.*` (`test_opaque_lane_db.cpp`: the client through a transport that calls the
  handler functions as the session does, against the store; no socket). The one real boundary, opt-in:
  `OpaqueLaneRealBoundaryDbTest.*` (`test_opaque_lane_socket_db.cpp`: the device listener over TLS 1.3, the session's
  100 Continue and `HttpTransport`), skipped unless `VH_LIVE_TESTS=1` (no credential needed):
  `VH_LIVE_TESTS=1 bash bin/tests/run_unit.sh -- --gtest_filter='OpaqueLaneRealBoundary*'`.

## The publisher (#554 slice E)

The core sends a vault's ciphertext and encrypted manifest to each accepted copy. No new cryptography, no new format.

- **The opaque chain** (`mirror/opaque/Chain.hpp`): one per vault, shared by all its opaque links, separate from any
  bucket chain. It is vl-vaultfmt's own `manifest::publish` (root = VHF1 kind 3, segments = kind 2, epoch = generation
  number) over `ChainStore`, an `ObjectStore` on migration 187's tables: a root PUT commits head + 1 under the
  `opaque_chain` row lock (If-Match on the head's ETag, the quoted root SHA-256), segments are staged until a commit
  names them, the layout hint is dropped. Content: `Manifest::collect` with `CollectOptions::local_files` (each file's
  current object is its backing VHF1 file from `files.encryption_iv`; no provider versions, tombstones, trash, deferred
  entries or snapshots), so a local vault and a vault with an encrypted upstream both publish from their own files. An
  unchanged vault (`differsFromRecorded` against the head) commits nothing. Keys: `sync::vault_manifest::keyLookupOf` /
  `sealingKeyOf` (shared with the manifest service). One publish per vault at a time (in-process mutex + the row lock).
- **Ids, as verified against the format code:** a content generation's object id = the first 16 bytes of its 32-byte
  VHF1 salt (`chain::contentId`; salts are fresh CSPRNG per sealing, so unique per vault in practice); a segment's =
  its sid (a fresh `vl::keykit::Uid`, 16 bytes); a KEV1 envelope's = its kid (`kev1::kid` = base32 of SHA-256(envelope)
  [0..16)); the root is the generation. Empty files are Plain (no salt): no object.
- **What each generation names** (`opaque_chain_object`): every content generation, segment and envelope with its
  first..last generation (last NULL: named by the head). `opaque_chain_generation` keeps the sealed roots back to
  `OpaqueChain::keepFrom` (per linked link with a head: head - retention + 1, the head when none has one); `prune`
  drops older roots and objects no kept generation names.
- **Delivery** (`mirror/opaque/Publisher.hpp`, `deliver(link, now)`): reconcile once per link (`peer.opaque.generations`
  for the head, which must be one of this chain's roots by hash, else failed `host_chain_diverged`; `peer.opaque.objects`
  pages seed `opaque_link_object`); retention when the owner's number changed (`retention_override` ? the link's :
  `vaults.opaque.retained_generations` now); then each generation from head + 1 (or, for a copy with no head, the
  chain's head alone): the objects it names that the copy does not hold (`OpaqueChain::missingFor`), each over
  `putObject` with seq = the generation it is sent with, recorded before the bytes (`intend`) so a retry resends the
  same facts; then `putGeneration` with parent = the chain's parent hash and introduces = held objects not yet
  introduced, at most `introducesLimit()` (the 32 MiB preamble's ~1.16 M ids; the rest stay staged there and are
  introduced by later generations). Content bytes: the backing file opened once, its size and its VHF1 header
  authenticated against the catalog's generation, key version and file uid (`vault::content::openHeader`), hashed
  (BLAKE2b, cached in the chain row) and streamed from that descriptor; a file that moved on to another generation is
  skipped (the generation names it, the copy goes without).
- **Incomplete generations.** The chain's head is committed only when the copy holds everything it names; otherwise
  the delivery stops behind with `content_changed` (a file changed or an envelope was unreadable while it was read) and
  the next sync sends a newer generation. An intermediate generation of a catch-up may name content this server no
  longer holds (a file overwritten since): it is committed without it (the host accepts only head + 1) and recorded in
  `opaque_link_publish.incomplete_through` (the newest such generation; generations after it are whole). A reconcile
  that finds a head this server did not record takes older retained generations as incomplete and the head as whole
  only when the copy holds everything it names (`completeHead` sends what it lacks later). `incomplete_through` clears
  once the copy no longer retains any such generation. The status shows it (`incomplete_through`; CLI "only
  generation N and later are restorable in full"; the console's note), next to "version history is not included".
  **What recovery (slice F) must do:** never assume a retained generation is restorable from the copy. With the core's
  database, restore only from generations after `incomplete_through`. Without it (total loss), check, before choosing a
  generation, that the copy holds every object its manifest names (`peer.opaque.objects` against the root and segments
  it reads, which the host can't do), prefer the head (always sent whole by this server), and for an older generation
  report the files whose content is missing instead of failing or restoring them empty; every object read is checked
  against the manifest (VHF1 authentication) regardless.
  Envelopes: the chain row's bytes, else `vault_key_envelope.envelope`, else the vault's bucket (`envelopes::storeFor`),
  the kid checked. Then deletions: held objects no generation from the copy's oldest retained one names
  (`peer.opaque.delete`, 1000 a message).
- **Refusals and states** (`opaque_link_publish`): never (`nothing_published` when the chain is empty) | publishing |
  current | behind (`host_busy` with `not_before` = now + Retry-After: not asked again before it, no wait or spin;
  `peer_link_down`; `host_unreachable`; `content_changed`) | failed (`legacy_content`, `opaque_bucket_only_files`, `opaque_keys_unavailable`,
  `opaque_not_linked`, `host_chain_diverged`, `generation_refused` after 3 re-reads, `object_conflict`, `host_refused`,
  `publish_error`). A refused generation (out_of_order, conflict, stale, not staged) re-reads the host's head and
  objects and retries from there; replay counts as committed. The real lane holds one `peer::Transfers` Background slot
  for the delivery and gives each request its own deadline (`LinkLane`).
- **Surfaces:** `ops::opaque_mirrors::sync(actor, ref, background)` (the offer's rule; `opaque_not_linked` for a row not
  accepted), CLI `vh mirror opaque sync <link>` (waits; prints the row with its publish lines), ws `mirror.opaque.sync`
  (runs on a `peer::Transfers::spawn` thread, `publishInBackground`, answering the row with publish state
  publishing), `toJson` `publish` (`publisher::statusJson`, model `OpaqueCopyPublish`: state, reason, detail,
  generation, chain_generation, published_at, objects/bytes sent and held, retention, incomplete_through, not_before,
  history "not_included"), `vh mirror opaque info` text, the console panel's publish line and Sync now
  (`features/mirrors/opaque`). `checkVault` (offer) refuses `opaque_bucket_only_files` too.
- Tests: `OpaquePublisherDbTest.*` (`test_opaque_publisher_db.cpp`: both ends in one database, the wire seam to
  `Hosted.hpp` and the lane seam (`setLaneForTesting`) to the lane's handler functions via
  `tests/helpers/opaque_lane.hpp`, uids mapped; create/overwrite/rename/delete/empty/3 MiB in chunks byte for byte,
  catch-up in order with its incomplete intermediate generations recorded and shown, a head never committed
  incomplete, re-read, busy, link down, introductions over several generations, retention, envelopes, legacy, the
  cache-vault refusal with nothing sent, CLI/ws/models, the host's owner check; after every test the capture check scans every ws message, lane target,
  header and body for the test's names, paths, plaintext markers, user name and the vault key's bytes and hex),
  `OpaqueMirrorWire.ThePublishersInstructionsCarryOnlyIdsNumbersAndHashes`,
  `SqlDeployerHistoryDb.OpaquePublisherMigration187IsAdditiveAndIdempotent`.

## Not built (later slices of #554)

Publishing in the background after changes (a service woken like the encrypted-upstream publisher; E2), recovery and
replay detection (F), removing an
accepted copy, link teardown, adoption after a re-pair, vault deletion's remove-or-keep (G), the console's offer dialog
and user guide (H).

## Known limits

- The object lane makes one connection per request (Connection: close), as the keyed sealed lane does, so every object
  costs a TLS handshake; not measured yet.
- A generation's introduced-ids list is at most 32 MiB (about a million ids): the publisher introduces the rest of a
  larger upload in later generations, so those objects stay staged on the host until then.
- A copy catching up gets intermediate generations whose content objects this server no longer holds (a file
  overwritten since) without them: those generations are recorded (`incomplete_through`) and never shown as restorable
  in full; the head is always sent whole. The host can't see this (it can't read manifests).
- An owner changing `vaults.opaque.retained_generations` reaches copies without a per-link retention at their next sync. Busy answers ask for a fixed `Retry-After: 30`. Damaged held bytes answer 500
  `opaque_bytes_damaged`. No quota or space check on lane puts (the offer checked space once).

- A cancel that crosses an acceptance in flight (the core cancels while the host's super admin accepts) leaves the
  host's empty opaque copy `linked` while the core's row is `cancelled`; the host's answer then finds no open row on
  the core. The teardown slice (G) resolves it; until then the host keeps an empty vault that nothing writes to.

## Open

- mirror.add's own rule (`ops::mirrors::requireManager`) asks `vault.roles.assign` with no target subject, which the
  role-assignment guard (`rbac/resolver/vault/policy/Roles.hpp`) never grants to anyone but a super admin, so only super
  admins can start a keyed mirror today (fails closed). The opaque offer asks it with the peer as the subject.

