# Opaque copies: the offer handshake, the object lane, the publisher, recovery, teardown, the claim, orphans and retention (#554 slices B+C, D, E, E2, F and G1, epic #552)

A server that owns a vault's keys (the **core**) offers the vault to a linked server (the **host**), which will hold it
as ciphertext only, as an opaque vault (`.claude/context/opaque-vaults.md`). This slice is the permission and the
handshake: after it, an accepted offer leaves an **empty** opaque vault on the host and a `linked` row on both servers.
Slice D adds the object lane the bytes travel on ("The object lane" below); slice E the publisher that sends them ("The
publisher"); slice E2 the service that runs it after every change ("The publisher service"); slice F recovery from a
copy and replay detection ("Recovery", "Replay detection"); slice G1 ending and removing a copy ("Ending a copy"); then
the claim in place ("Claiming a kept copy"), the claim verifier and claiming an orphan over the link ("Orphaned copies and
claiming over the link", migration 192).
Plan of record: the first comment on #554 (slices A to H).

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
  `MirrorPermissions::OfferOpaque`), super_admin only among the built-in roles. `admin.mirror.dump_opaque` (bit 3,
  migration 197; product owner 2026-12-09: only a super admin or a privileged admin on the holding node dumps an
  orphan's ciphertext): lists the opaque vaults held here and dumps them through the CLI here (`ops::opaque_vaults`),
  super_admin only among the built-in roles; never over a link.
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
- Ending a copy (slice G1, `mirror/opaque/Teardown.hpp`): `peer.opaque.end` (core -> host: link_uid, vault_uid,
  remove_copy Flag; reply state, copy removed|kept|missing) and `peer.opaque.removed` (host -> core: link_uid,
  vault_uid; reply state).
- Claiming an orphan (#554, "Orphaned copies and claiming over the link"): `peer.opaque.verifier` (core -> host:
  vault_uid, verifier Hash, optional envelopes ClaimEnvelopeList: 0..`kMaxClaimEnvelopes` = 16 of exactly 300 lower-case
  hex digits; reply state `recorded`), `peer.opaque.claim.envelopes` (claimant -> holder: copy Count; reply envelopes
  ClaimEnvelopeList: the one answer before a proof), `peer.opaque.rebind` (claimant -> holder: claim LinkUid, link_uid
  LinkUid, tokens TokenList, key_fingerprint, retention; reply state, generation) and `peer.opaque.rebind.state`
  (link_uid; reply state, `unknown` final), "Keeping the copy" below, `peer.opaque.orphans` (claimant -> holder: no members; reply orphans
  OrphanList of exactly {copy, display_name, size_bytes, objects, generations, owner_node_id (kind NodeId: 1..64
  printable, no spaces), claimable, and optional kit_claimable}), `peer.opaque.claim` (copy Count, tokens TokenList: 1..`kMaxClaimTokens` = 16
  Hash-shaped; reply claim LinkUid, vault_uid, idle_seconds) and `peer.opaque.claim.end` (claim; reply state ended |
  unknown).
- Retention (#554, "How long a copy is kept"): `retain_days` on `.offer`, `.retention` (whose `retention` became
  optional) and `.end`; the holder's report (`keep_removed`, `retain_days`, `at_end`) on the `.generations`,
  `.retention` and `.end` replies, `discard_at` on `.end`'s and on the OrphanList entries; feature `opaque_retention`.
  No new command.
- `Router::isPeerWireCommand` admits exactly these sixteen (fail closed; `OpaqueMirrorWire.EveryCommandIsAPeerWireCommand`).

## The protocol (`core/include/mirror/opaque/Offer.hpp`, `core/src/mirror/opaque/Offer.cpp`)

- Core preconditions (`checkVault`, typed refusals): not_found, `opaque_not_key_owner` (an opaque vault, or a copy held
  here for another server), vault_pending_deletion, vault_unavailable, `opaque_already_held` (keyed mirror core row or
  active keyed start with that peer, or an open opaque row with it), legacy_content (`RemoteAttach::legacyContent`, the
  encrypted upstream's precondition), peer_not_linked, peer_link_down, `opaque_not_supported`.
- Capability: `peer.hello` carries `features` (`peer::ownFeatures()`, `peer::kFeatureOpaqueCopy` = `opaque_copy`, and
  since migration 192 `peer::kFeatureOpaqueClaim` = `opaque_claim`: verifiers, orphans and claims), kept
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
- Cancel (core): `offered` -> cancelled, told; a `linked` row is refused `opaque_copy_held` (end it: "Ending a copy").
- Fingerprint: `fingerprintOf(key)` = SHA-256 hex; `ownFingerprint()` of `vault::attestation::currentPublicKey()`.
- `refuseIfLinked(vault)` (`opaque_link_exists`): called first by `mirror::switching` `switchBegin` (both the core's
  own request and the mirror's peer.mirror.switch.request) and `mirror::takeover::take`. `mirror::start::offerVault`
  refuses `opaque_already_held` for a peer that holds or is offered an opaque copy.
- `Offers` (the service): driven by `mirror::start::Service::tick` (no runtime service of its own): ends every open row
  of an unlinked (revoked or gone) peer (`endUnlinked`, "Ending a copy") and drops its notices, expires, sweeps
  (never a host `ended` row: its ciphertext is still there), then tells what `notify` says (offer, answer, cancel, end,
  removed), retrying after 5 s; an offer the host refuses as a message (invalid, denied, unauthorized, not_found) fails.
- Audit: opaque.mirror.offer, .accept, .decline, .cancel, .linked, and slice G1's .end, .ended, .remove, .removed,
  .unlinked, opaque.vault.close and .remove (ids and numbers only, never the display name).

## Surfaces

- `ops::opaque_mirrors` (`core/include/ops/OpaqueMirrors.hpp`): offer, cancel, status (core rows of a vault), list (both
  sides), pending, accept, decline, mayOffer, toJson (with `boundary`). Who: offer/cancel the vault's owner, a super
  admin, or `admin.mirror.offer_opaque` with the vault's admin Edit and `vault.roles.assign` with the peer as the target
  subject; status the same without the peer; pending/accept/decline/list super admins. `peer_policy::requirePerson`:
  never an agent, scoped or relayed device. Offer takes the keys step-up in the console, bound to the vault
  (`mirror.opaque.offer:<vault>`), after the preconditions: the same exposure class and the same mechanism as
  `vault.remote.attach` (the vault's ciphertext, later its recovery-wrapped keys, leave this node). The CLI on the host
  socket asks none, as for every step-up. A full-access, directly connected paired device (Desktop) asks none either
  (Cooper, 2026-12-09): `stepup::deviceSessionSatisfiesAction` names exactly `mirror.opaque.offer:<id>` (keys),
  `mirror.opaque.end:<id>` and `mirror.opaque.remove:<id>` (data.destroy), checked after the recovery cooldown (which
  still holds the offer back), audited `auth.stepup.grant` method `device_session`. No other keys/data.destroy action;
  scoped devices, agents (incl. Desktop's AI bridge on the device `/mcp`) and relayed devices are refused as before
  (`DeviceApprovalGrants.StepUpForTheThreeOpaqueCopyActionsOnAFullAccessDirectDeviceOnly`,
  `OpaqueMirrorOfferDbTest.TheConsoleStepsUpToOfferAnOpaqueCopyBoundToTheVault`,
  `OpaqueTeardownDbTest.APairedDesktopEndsWithRemovalAndRemovesWithoutAConsoleApproval`).
- ws `mirror.opaque.offer|cancel|get|list|pending|accept|decline|sync|end|remove` (`handler/OpaqueMirrors.cpp`), contract
  `core/usage/src/contract/ws/mirror_opaque.cpp`, models `OpaqueMirrorLink`, `OpaqueCopyBoundary`
  (`models/opaque.cpp`).
- CLI `vh mirror opaque offer <vault> --to <server> [--retention N] | cancel <link> | end <link> --remove-copy|--keep-copy
  | remove <link> | info <vault> | list | pending | accept <link> | decline <link> | sync <link>` (`usages/mirror.cpp`,
  `commands/mirror.cpp` `handleOpaque`). MCP: excluded with all of `vh mirror`.
- Config `vaults.opaque.retained_generations` (default 5, 1..1000; `VaultsOpaqueConfig`).
- Console: `web/src/features/mirrors/opaque/` (`OpaqueCopiesPanel.tsx`, `next/dynamic` on the Mirrors page, shown
  only while a row is open or a host copy is kept (`openLinks` in `links.ts`); `copy.ts` holds every sentence for
  #555; pure `model.ts` + `model.test.ts`). **Offer** (slice H): the page's "Offer an opaque copy" button (its label is
  `OPAQUE_OFFER_LABEL` in `links.ts`, the only opaque module the routes import statically, through `queries.ts` and the
  page) opens `OfferOpaqueDialog.tsx` (`next/dynamic`): the vault (`offerVaults`: not a mirror or orphaned copy held
  here), the linked server (`whyUnavailable` from data already loaded: revoked, not connected (a hello's features are
  known only while connected), `peer.list` `health.features` without `opaque_copy`, or the vault already held there
  by an open core row or a keyed mirror), an optional retention (`parseRetention`, 1..1000, blank = the server's
  default) and the boundary stated in two lists before Offer; the keys step-up through the shell. **End** (slice H):
  End copy on a core `linked` row (`mayEnd`) opens `EndOpaqueCopyDialog.tsx` (`next/dynamic` from the panel): Remove it
  there / Keep it there, closed (`ChoiceCards`, no default; `endPayload`), remove takes the data-destroy step-up; the
  row then shows Ending until the host is told. Typed refusals of every `mirror.opaque.*` command are shown in
  `copy.ts`'s words (`refusalSentence`, `parts.tsx` `OpaqueError` around `PeerError`, the code kept), any other with
  the server's own sentence. The Mirrors page is behind `PeersGate` (super admins), who may always offer, so no
  `mayOffer` read exists or is needed in the console. Recovery stays CLI-only: ws `vault.recover` refuses anything but
  a paired device (`recover_requires_device`) and the console has no vault recovery flow. The role editor groups
  `admin.mirror.*` as "Mirrored vaults". User guide: `docs/mirroring/opaque-copies.md`; claims: spec 05 §3 and §6.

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
- **Kept connections** (HTTP/1.1 keep-alive; the keyed sealed lane is unchanged, one request per connection): a
  delivery's or a recovery's requests share one connection. Every request is resolved afresh on it (`resolve`: the
  `peer` row now, the vault by uid, owner node id, pinned fingerprint, closed copy), never once per connection; a
  `peer_revoked` answer closes it; unlinking still closes it (`peer_object::track`). Host bounds (`PeerOpaque.hpp`,
  constants): `kIdleTimeout` 20 s for the next request (the device listener's keep-alive wait) and
  `kMaxRequestsPerConnection` 1000 (the 1000th answer says Connection: close; the next dials through the listener,
  which authorizes the key again); each request keeps the session's 60 s read/write inactivity limits and the body
  limits. A PUT keeps the connection only when its body was read to its end (`peer_opaque::keepsConnection`, and the
  parser done): an answer given before the body (a refusal, already_held, a replay) or after part of it closes the
  connection rather than resynchronise; a failed pull drops it unanswered as before. Client (`peer::object::exchange`
  with a `KeptConnection`, held by `HttpTransport`, which `LinkLane` keeps for the delivery's or recovery's life, each
  request its own deadline): keeps the connection only while it is clean (the answer's Connection header, its body read
  to the end, a request body sent whole: after an answer that came instead of 100 Continue it closes); a kept
  connection that fails before any byte of the answer is dialed again once and the request resent when
  `object::resendable` allows (GET, HEAD; a PUT only before its body, which waits for 100 Continue, so always at that
  point; the lane's PUTs are idempotent besides: the same object is already_held, the same generation a replay, which
  the publisher counts as committed); any other failure is reported as before (Interrupted), so the publisher's
  retries see the same reasons. No pool: the lane closes with its owner. Counters: `KeptConnection::connections|
  requests|resent` (logged at debug when a `LinkLane` ends) and `peer_opaque::counters()` on the host.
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
- Tests: `OpaqueLaneAddress.*`, `OpaqueLaneMapping.*`, `OpaqueLaneClient.*`, `OpaqueLaneKeptConnection.*` (DB-free,
  `test_opaque_lane.cpp`, scripted transport; the resend rule and the host's keep rule) and `OpaqueLaneDbTest.*`
  (`test_opaque_lane_db.cpp`: the client through a transport that calls the handler functions as the session does,
  against the store; no socket; `HandlerTransport` models one kept connection with the session's own keep rule and
  counts connections, so `AKeptConnectionCarriesRequestsUntilABodyIsLeftUnread` and
  `EveryRequestOnAKeptConnectionIsResolvedAgain` (closed copy, removed copy, key replaced, revoked) run on one).
  `OpaquePublisherDbTest.CreateUpload…` and `OpaqueRecoverDbTest.AVaultComesBackOverTheLink…` assert one connection
  for a delivery and for a recovery. The one real boundary, opt-in:
  `OpaqueLaneRealBoundaryDbTest.*` (`test_opaque_lane_socket_db.cpp`: the device listener over TLS 1.3, the session's
  100 Continue and `HttpTransport`; and lane reuse: six requests on one connection at both ends, the copy closed and
  the link revoked between two requests on a kept connection, an idle one closed by the host resent once on a new
  one), skipped unless `VH_LIVE_TESTS=1` (no credential needed):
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
- **The claim verifier** (#554, migration 192; spec 03 §5.9, `mirror/opaque/ClaimToken.hpp`): every delivery, after the
  replay check and before retention and any generation, sends `peer.opaque.verifier` (SHA-256 of
  `HKDF-SHA-256(salt = label, IKM = K_v, info = "vh.opaque.claim.v1" ‖ vault uid ‖ UInt32BE(v))`, v the current key
  version) when `opaque_link_publish.claim_key_version_sent` is not the current version, and on every delivery that
  reconciles; only to a host whose hello names `opaque_claim` (an older host gets none and is published to as before;
  its copy can't be claimed over the link). No engine or key: behind `opaque_keys_unavailable` (retried). The verifier
  is derived again each time; only the version is stored here. The host's `verifierReceived` (Hosted.cpp, owner-checked
  as the other instructions, refused for a closed copy) stores it in `opaque_vault.claim_verifier`; never logged.
  **Claim envelopes** (product owner 2026-12-10, spec 03 §5.10, `mirror/opaque/ClaimEnvelope.hpp`, migration 193): to a
  host whose hello also names `opaque_claim_kit`, the verifier carries `envelopes`: the same token wrapped to each
  usable recovery grant (`RecoveryGrants::usable`, sorted by recipient id, at most 16) as KEV1 purpose 3, suite 1, label
  `vh.kev1.claim` (no new algorithm: the KEV1 construction in the server, because vl-keykit writes purpose 1 only;
  `OpaqueClaimEnvelope.TheWrapIsKev1sByteForByte`). Sent again when `opaque_link_publish.claim_recipients_sent` (SHA-256
  over the sorted recipient ids, `claim::recipientsDigest`; NULL to a host without the feature) differs, so an added or
  revoked recipient resends at once, besides a new key version and a reconcile. The host checks each by its prefix
  (`claim::inspectEnvelope`: purpose 3, suite 1, class 0, 150 bytes) and `Opaque::setClaimVerifier` replaces the set in
  `opaque_claim_envelope` in the verifier's transaction (never merged: a retired version's or revoked recipient's
  envelope is gone with the next set).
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
  Recovery (slice F, "Recovery" below) honours this: generations up to `incomplete_through` are refused while the
  records exist, and every generation is checked object by object against its decrypted manifest before it is used.
  Envelopes: the chain row's bytes, else `vault_key_envelope.envelope`, else the vault's bucket (`envelopes::storeFor`),
  the kid checked. Then deletions: held objects no generation from the copy's oldest retained one names
  (`peer.opaque.delete`, 1000 a message).
- **Refusals and states** (`opaque_link_publish`): never (`nothing_published` when the chain is empty) | publishing |
  current | behind (`host_busy` with `not_before` = now + Retry-After: not asked again before it, no wait or spin;
  `peer_link_down`; `host_unreachable`; `content_changed`; `generation_refused`: refused again after one re-read;
  `publish_error`: this server could not publish; `opaque_keys_unavailable`: no engine or keys loaded yet) | failed
  (needs a person, never retried on its own: `legacy_content`, `opaque_bucket_only_files`, `opaque_not_linked`,
  `peer_revoked` (the peer row revoked here, or the lane's 403 `peer_revoked`), `host_copy_missing` (the wire's or the
  lane's `not_found`: the host removed the copy, or holds none for our key), `host_chain_diverged`,
  `host_chain_rolled_back` (slice F, "Replay detection"), `object_conflict`, `host_refused`).
  `publisher::retried(reason)` is the one list; `finish` turns any stop into behind or failed by it
  and stamps `behind_since` (migration 188) when the copy stops being current, clearing it when current. A refused
  generation (out_of_order, conflict, stale, not staged) re-reads the host's head and objects and retries from there
  once per call (`kRereads` = 1), then backs off (the service); replay counts as committed. The real lane holds one `peer::Transfers` Background slot
  for the delivery and gives each request its own deadline, all on one kept connection (`LinkLane`, "The object lane").
- **Surfaces:** `ops::opaque_mirrors::sync(actor, ref, background)` (the offer's rule; `opaque_not_linked` for a row not
  accepted; through `PublishService::active()->syncNow` while the service runs, else as below), CLI
  `vh mirror opaque sync <link>` (waits; prints the row with its publish lines), ws `mirror.opaque.sync` (the service's
  syncNow without waiting, or without it a `peer::Transfers::spawn` thread, `publishInBackground`; answers the row with
  publish state publishing), `toJson` `publish` (`publisher::statusJson`, model `OpaqueCopyPublish`: state, reason,
  detail, generation, chain_generation, published_at, objects/bytes sent and held, retention, incomplete_through,
  not_before, next_attempt_at (behind only), attempts, behind_since, history "not_included"), `vh mirror opaque info`
  text (the next attempt line, or "not retried on its own" for failed), the console panel's publish line, next
  attempt, last error, the failed note and Sync now (`features/mirrors/opaque`, sentences in `copy.ts`). `checkVault`
  (offer) refuses `opaque_bucket_only_files` too. `publishChain(vault, links, now)` is the chain step alone (a refusal
  recorded on each given link not being delivered, `try_lock` on its delivery mutex); `publish` = it + `deliver`.
- Tests: `OpaquePublisherDbTest.*` (`test_opaque_publisher_db.cpp`: both ends in one database, the wire seam to
  `Hosted.hpp` and the lane seam (`setLaneForTesting`) to the lane's handler functions via
  `tests/helpers/opaque_lane.hpp`, uids mapped; create/overwrite/rename/delete/empty/3 MiB in chunks byte for byte,
  catch-up in order with its incomplete intermediate generations recorded and shown, a head never committed
  incomplete, re-read, busy, link down, introductions over several generations, retention, envelopes, legacy, the
  cache-vault refusal with nothing sent, CLI/ws/models, the host's owner check; after every test the capture check scans every ws message, lane target,
  header and body for the test's names, paths, plaintext markers, user name and the vault key's bytes and hex),
  `OpaqueMirrorWire.ThePublishersInstructionsCarryOnlyIdsNumbersAndHashes`,
  `SqlDeployerHistoryDb.OpaquePublisherMigration187IsAdditiveAndIdempotent`.


## The publisher service (#554 slice E2)

`mirror/opaque/PublishService.hpp`, runtime service `OpaqueCopyPublisher` (after MirrorFollower; stopped before it and
before PeerLinks, whose transfer threads its jobs run on). After a vault with accepted copies changes, publishes it to
each copy without anyone syncing.

- **Woken by the journal**, no polling of its own: `db::query::fs::ChangeLog::setObserver` (one in-process observer of
  every sequencing pass that numbered something, whoever ran it: the ws change push, the janitor, `fs.changes.list`)
  is set by the running daemon instance while this server has accepted copies; `protocols::ws::ChangeNotifier::tick`
  sequences while an observer is set even with no session subscribed (250 ms, a cheap read when nothing is pending).
  The encrypted-upstream publisher is *not* woken that way: it is `sync::Controller`'s Cloud pass, scheduled by
  `requestSync` from ops/upload paths (2 s quiet, 30 s cap, `kWriteQuiet`/`kWriteMaxDelay`) and its periodic
  interval; FUSE writes reach it only through the periodic pass. The journal covers every write path (FUSE seal,
  uploads, ws, sync downloads, keyed-mirror apply) but not key rotation re-encryption (not journaled, migration 170).
  Re-seals the journal does not record reach the same observer through `ChangeLog::notifyResealed(vault)` (a pass
  naming the vault at revision 0; no client is told): a key rotation pass that re-sealed anything
  (`sync::rotation::PassDeps::resealed`, wired by `rotation::passDeps`, which `sync::Local` uses), and at start the
  sidecar recovery and the at-rest repair (`Local::repairAtRestOnce`). Paths that rewrite stored files, as checked
  against the files trigger (migrations 115, 170: a new IV under the same key version is journaled, a new IV with a new
  key version or a content hash under `vh.key_rotation` is not): format conversion and the layout migration re-seal
  under the same key version (journaled); cache hydration (`CloudRemoteRead`) can record a remote generation with
  another key version unjournaled, but only for cache vaults, which copies refuse (`opaque_bucket_only_files`). One
  publish per settle: the notification goes through the debounce.
- **Link up** (`peer::LinkService::setLinkUpObserver`, called from `adopt` when a hello's connection is kept; set and
  cleared with the journal observer; the only link-up hook for opaque copies): first, every copy on that server not
  being delivered and not waiting on a person gets a replay check (`check_at`: a `PublishBackend::check` job,
  `publisher::check`, slice F "Replay detection") that runs before any delivery of it; a `host_chain_rolled_back` or
  `host_chain_diverged` verdict stops it as a failed reason does (`needs_person`, the count up, no next attempt).
  Then each copy on that server that is behind for `peer_link_down` or `host_unreachable` is due at once (a busy
  host's `not_before` holds), its count kept; at most one such retry until a scheduled attempt has run (`wake_used`),
  so a flapping link costs at most twice the normal deliveries (and one check per link-up). Each check logs one debug
  line (`replay check on link-up: <verdict>`).
  The loop otherwise sleeps until the next due time, and every job's end (chain, delivery, check) wakes it to look
  again (before the two-daemon drill found it, a chain publish's or delivery's end only notified the loop without
  waking it, so the copies it made due waited for the 5-minute refresh); the accepted rows are read at start, on `linksChanged()` (an
  offer accepted on the core, `answerReceived`) and every 5 min. Idle sequencing cost: `ChangeLog::sequence()` with
  nothing pending is one statement in one transaction (the revision row by key plus `EXISTS` on the pending rows'
  partial index), every 250 ms while the observer is set.
- **Schedule** (`PublishPolicy`): a change makes the vault due 2 s later, later changes move it up to 30 s after the
  first (sync::Controller's window). One chain publish per vault at a time; one delivery per link at a time; a link's
  delivery waits while its vault's chain publishes; links are delivered independently (each job on a
  `peer::Transfers::spawn` thread), so a slow or down peer holds back no other. A chain publish may run while another
  link of the vault is being delivered; a link whose delivery overlapped a fresh generation (`chain_moved`, or the
  report's `chain_head` past its head) is delivered again at once.
- **Retries:** a retried reason backs off `backoff(n)` = min(cap, 30 s * 2^(n-1)) less up to a quarter by jitter
  (`[0.75, 1)` of it from the injected random; 23, 45, 90, 180, 360, 675 s at jitter 0; cap 15 min), never before a
  busy host's `not_before`; `content_changed` owes the vault a new chain publish after 2 s for the first 3 in a row,
  then backs off; a chain refusal that is retried (`opaque_keys_unavailable`, `publish_error`) owes the vault after
  the backoff. A failed reason (needs a person) stops the link (`needs_person`) until a manual sync. A success
  (current, or never: nothing to publish) resets the count. The count and the next attempt are on the row
  (`opaque_link_publish.attempts`, `next_attempt_at`, migration 188; only `OpaqueLinkPublish::schedule` writes them).
- **Start:** every link is new to the service, so every vault with copies publishes its chain at once (an unchanged
  vault commits nothing), and each copy that lacks the head or is not current is delivered (busy hosts' Retry-After
  holds; the persisted backoff does not delay a restart; the count carries on). A failed row stays stopped.
- **Manual sync** (`syncNow(link, wait)`): clears needs_person, marks the link forced (backoff skipped), owes the vault
  a chain publish now and marks the row publishing; while the link is being delivered nothing new starts until that
  delivery ends, then the chain and the link run once more. `wait`: until a delivery that started after the call
  ended (or the chain was refused, or the service stopped). The CLI waits; ws does not.
- **Injected** (`PublishService(backend, clock, random, runner, policy)`): `PublishBackend` (the daemon's
  `databaseBackend()`: `OpaqueLinks`, `publisher::publishChain|deliver|check|markPublishing`,
  `OpaqueLinkPublish::schedule`),
  the clock (seconds), jitter, the runner. Tests drive `tick()` by hand; only the running daemon instance sets the
  journal observer; `setActiveForTesting` routes `ops::opaque_mirrors::sync` to a test instance.
- **Health:** `system.storage.opaque_copy_behind` (`.claude/context/health-findings.md`): failed copies at once as an
  error, copies behind more than 24 h as a warning.
- **Tests:** `OpaquePublishServiceThread.AJobEndingWhileTheLoopWaitsStartsWhatItMadeDue` (the real loop, jobs on
  their own threads: a chain's and a delivery's end start what they made due), `OpaquePublishServiceTest.*` and
  `OpaqueCopyBehindFinding.*` (`test_opaque_publish_service.cpp`, DB-free:
  fake backend, clock, jitter 0, inline or queued runner: resume on start, one debounced publish, burst and cap, two
  copies one down, a slow copy, each failure class's exact schedule, needs-person classes never retried, no spin over
  a simulated day, manual sync during a publish / on a failed copy / past a backoff, a link coming up and a flapping
  link, the observers' lifecycle, the finding; `OpaquePublishServiceThread.*` starts and stops the real thread);
  `OpaquePublisherDbTest.TheService*` and `.ACopyBehindForADay*` (`test_opaque_publisher_db.cpp`: the database backend
  through the wire and lane seams, woken by `ChangeLog::sequence` through `ChangeNotifier::tick`, the capture check
  over everything sent; a key rotation published once though not journaled; the journal sequenced only while there
  are copies); `SqlDeployerHistoryDb.OpaquePublisherRetryMigration188IsAdditiveAndIdempotent`.

## Replay detection (#554 slice F, `mirror/opaque/Replay.hpp`)

- **The record** (migration 189): `opaque_link_publish.head_hash`, the BLAKE2b of the generation the core recorded as
  the copy's head (`head_generation`), set whenever the publisher records a head (committed, a replay answer, a
  reconcile). The row outlives the vault (the link row keeps `vault_uid`; `vault_id` goes NULL on deletion).
- **The rule** (`replay::check`, pure): the host's retained chain (`peer.opaque.generations`) must be consecutive, each
  naming its predecessor's hash as parent; against the record, no head (or one older than the recorded generation) is
  `host_chain_rolled_back`, another hash at the recorded generation (or a first retained generation that does not follow
  a pruned recorded one) `host_chain_diverged`; any generation the core's chain still keeps with another hash is
  `host_chain_diverged` (the slice E name, kept). The host can't forge a generation (sealed under the vault's keys, its
  epoch inside), so this catches a copy serving an older state or another chain.
- **Where:** every delivery (`Delivery::checkHost` before anything is sent: a reconciled link asks the generations
  once more; the service's deliveries and a manual sync go through it), `publisher::check(link)` alone (no byte sent),
  which the publisher service runs for each copy of a linked server when its link comes up, before any of them is
  delivered (its link-up observer, "The publisher service"; there is no other link-up hook), and a recovery over the
  link (`recover::choose`). A verdict is a failure that needs a person: not in `publisher::retried()`, so the link is
  `failed` with the reason (the status, `vh mirror opaque info`, the console's publish line show it), the service stops
  it until a manual sync, and `system.storage.opaque_copy_behind` is raised at once; the recorded head is kept;
  nothing is sent, deleted or recorded on either side. A manual sync checks again and stays failed while the host's
  chain is wrong (the copy is replaced by ending it with remove and offering the vault again: "Ending a copy").
- **After total loss** this server has no record: see Recovery's limits.

## Recovery (#554 slice F, `mirror/opaque/Recover.hpp`, `ops::vault_recover` `Request::opaque`)

A vault comes back from its opaque copy as a **local vault** on this server. No new cryptography, format or key handling:
the bucket recovery's planner (`vault::recover::plan`, D1 proofs, salvage rule, step-up, refusals) runs unchanged over
`CopyStore`, an `ObjectStore` that shows the chosen generation as a bucket's root (`.vaulthalla/root`), its segments
(`.vaulthalla/seg/<sid>` = object id) and the copy's recovery envelopes (`.vaulthalla/key/<kid>`: every held object of at
most 1024 bytes is read and kept when `kev1::kid(bytes)` is its id). `o/` lists nothing (content is addressed by
generation, not file uid): the recovery checks content against the manifest itself.

- **Sources** (`recover::Source`): **the link** (`linkSource`: a core row, `linked`, peer linked, up, hello names
  `opaque_copy`; `peer.opaque.generations|objects` through the wire choke point, no new members; bytes by the lane's
  GET via `publisher::laneTo`, an Interactive transfer slot, resumed up to 3 times, BLAKE2b and size checked as they
  arrive). The host serves only the pinned key owner, unchanged, so this works while this server is that owner (vault
  lost, server not); a host that answers `not_found` is reported `opaque_not_linked` (re-binding a rebuilt server is
  slice G). **A dump** (`DumpReader`: ustar fed in order, each member written to staging and hashed as it goes, the index
  read last and every member checked against it; damaged or unlisted members are not used; bounded index 256 MiB).
- **Staging** (`Staging`): `<backing root>/.opaque-recover-<random>/{objects,manifests,tree}`, one recovery at a time
  per process (`opaque_recovery_running`), leftovers swept by the next. Everything is downloaded and authenticated
  there before anything is written.
- **The flow** (`recoverFromCopy`): authorize (`requireKeyMaterialAccess` as for a bucket: agents and the console
  refused; the link source super admins only; owner/name like `create`; step-up `vault.recover:opaque:<link|dump>`) →
  `vault_uid_exists` → `choose` (replay check against the link's record, then the generation: `--generation`, default
  the head; `opaque_copy_empty`, `opaque_generation_not_held`) → the kit's (and a cloud's) checkpoint stripped: it is a
  position on the bucket chain (`remote_manifest_state`), never the opaque chain → `plan` (a read the loader fell back
  from is rethrown: `CopyStore::rethrowIfFailed`; blind or any plan issue is `opaque_manifest_damaged`) →
  `verifyManifest` (epoch = generation, every segment present and as pinned) → `contentFiles`/`missing` before any
  content is downloaded: any file whose object the copy lacks (or holds damaged) refuses with
  `opaque_generation_incomplete` (`opaque_object_damaged` when damaged), the count and the first 20 paths (readable
  here: the manifest is decrypted on the owner's node); a generation ≤ `incomplete_through` likewise → dry run returns
  the report here → salvage consent as for a bucket → free space → `prepare` (each object staged, size and BLAKE2b
  checked, `vault::content::verifyFile` against vault uid, file uid, generation, key version and size; moved into the
  backing tree under fresh aliases; empty files created; relative symlinks made) → `place` (one rename of the tree to
  `<backing root>/<mount_point>`) → `Recover::apply` with `Target::Local` and the aliases (rows: vault type local, sync +
  fsync, the tree, keys, grants, envelopes; no S3 binding, index, versions, trash or bucket chain position); a failed
  apply takes the tree back out (`unplace`) → audit `vault.recover` (source, generation, link) → reinstate, salvage.
- **Same server, link source:** this server's own attestation never proves a key (D1, `SelfAttested`), so a recovery
  over the link on the server that published it is a salvage (`--salvage --confirm-name`), as for a bucket.
- **Report** (`VaultRecoverResult.opaque`, model `VaultRecoverOpaque`): source, link, generation, head,
  oldest_retained, recorded_generation, incomplete_through, missing {count, damaged, paths}, history `not_included`;
  `restored` adds empty_files, bytes, plaintext_bytes. Freshness `verified` with a record whose check passed, else
  `unverified` with the limit below.
- **Surfaces:** CLI `vh vault recover --from-copy <link> | --from-dump <archive> [--generation N]` with `--kit`/`--export`
  (the existing recover verb: same material bundle, permissions, step-up, dry run, `--into`, salvage confirmation and
  output; MCP already excludes it). The dump is a put transfer (`transfer::planLocal` knows `vault recover --from-dump`,
  `recover_cli::receiveDump` feeds each data frame to the reader) beside the attached kit. ws `vault.recover` takes
  `opaque_link` and `generation` instead of `api_key_id`/`bucket` (a dump has no ws lane, as the dump itself).
- **Limits:** after total loss (a dump, or a link whose records are gone) nothing records what the copy held last, so a
  copy that serves an older generation it still retains can't be told from its newest one (freshness unverified; the
  report and the usage say so). A rollback past this server's record is caught only while the record exists. The
  recovered vault starts a new opaque chain: it is not bound back to the link (re-binding and adoption are slice G).
  Version history is not in a copy. One recovery from a copy at a time per process.

### Claiming a kept copy (`--from-held`, `Request::Opaque::held`)

The host's own way to turn a kept copy into a vault, without a dump: a super admin of the holding server (a person:
`peer_policy::requirePerson`, as for the link source; plus `requireKeyMaterialAccess`) with the kit or export restores
the closed copy in place. Decided by the product owner 2026-12-09; nothing beyond it (no re-attach to another server, no
claim over the link).
- **Which copies** (`recover::requireClaimable`, typed `opaque_copy_in_use` naming `vh mirror opaque end --keep-copy`
  and unlinking): the opaque vault closed and no host row of it `linked` or `pending`: a host row `ended`, or none (a
  copy left with no open row); and no claim over the link holding it (`opaque_vault_busy`, "Orphaned copies"). Checked
  before anything, under the `ClaimTurn` again, and in the transaction under the rows' locks.
- **The third source** (`recover::heldSource`, kind `held`): the store's read-outs (`objects()`, `generations()`,
  `record()`) and the held files at `objectPath`/`manifestPath`, as the dump reads them (the owner-checked reads refuse a
  closed vault). Files missing or of another size are damaged. Staging hard-links each held file (a copy on EXDEV, EPERM,
  EMLINK, ENOTSUP), then checks its size and BLAKE2b against the record; `prepare` moves the links into the tree, never
  the held files (no free-space check while linking: `Source::stagesInPlace`). Freshness unverified in the dump's words.
- **The swap** (comment in `Recover.hpp`, "Claiming a kept copy"; `ops::vault_recover` `recoverFromCopy`):
  1. `vault::opaque::ClaimTurn` (Store.cpp `Turns::claiming`): refused `opaque_vault_busy` while a dump waits or runs;
     while held, owner writes, dumps and `remove()` are refused `opaque_vault_busy` at once (never queued behind it);
  2. staging and the tree (slice F unchanged; fault point `after_staging`);
  3. `ClaimMarker::write`: `<backing>/.opaque-claim-<random>` (JSON: copy vault id and alias, new vault id and mount
     point), fsynced with its directory;
  4. `place` (fault point `after_rename`);
  5. one transaction, `Recover::apply` with `RecoverInput::in_transaction` (`recover::claimRows`: `lockClosed` (the copy's
     row lock), `OpaqueLinks::hostRowsLocked` (FOR UPDATE), claimable again, `settleClaimed` (ended -> removed, reason
     `claimed`, copy `removed`, nobody told), `vault::opaque::removeRows`) then the vault's rows, then `before_commit`
     (fault point `database`); the uid passes from the copy to the vault in one commit;
  6. after it: fault point `after_commit`, `vault::opaque::claimed` (gate `retired`, audit `opaque.vault.claim`), then
     `ClaimMarker::settle` removes the copy's directory and the marker; audit `vault.recover` (source held,
     opaque_vault, links_settled, objects, generations, bytes).
  A failure before the commit: `settle` asks the database (the new vault's row), finds nothing committed and removes the
  placed tree, the copy untouched; a commit whose answer was lost settles as committed and the claim succeeds with a
  note. A crash anywhere from 3 on leaves the marker: `recover::sweepClaims` runs at start-up (`main.cpp`, before the gate
  loads) and before every recovery's staging (`Staging::create`): committed -> the copy's directory goes (never one a
  vault row names) and the gate forgets it; not committed -> the placed tree goes. No migration.
- **After it:** an ordinary local vault owned as for `--from-dump` (`--owner`, else the caller), a new opaque chain if it
  is ever offered; the host row reads "claimed" in `vh mirror opaque list` and is no longer a kept copy; the report adds
  `opaque.opaque_vault`, `opaque.claimed {objects, generations, bytes, links_settled}` and `opaque.key_holder`, the one
  sentence that this server now holds the vault's keys (CLI output, usage, docs, ws description). Step-up
  `vault.recover:opaque:held:<id>`. ws `vault.recover` member `opaque_vault` (refusals `opaque_copy_in_use`,
  `opaque_vault_busy`).
- Tests (`test_opaque_recover_db.cpp`, the claim at the end): a kept copy claimed (another node: canonical) by content
  and tree, the copy's rows, directory and gate entry gone, its row settled; a dry run writing nothing; `--generation 1`
  and a copy with no row; linked refused (open, and closed with its row still linked), not an opaque vault; an incomplete
  generation and a held file gone from disk refused; an admin who is not a super admin, an agent; a dump running
  refuses the claim, and removal and a dump are refused while a claim runs; each failure point (`after_staging`,
  `after_rename`, `database`) leaves the copy byte for byte as it was (record, objects, generations, held files' hashes,
  directory listing, host row, the backing root's entries) and a retry succeeds; a stop after the commit settled by the
  next sweep, and a marker that never committed; the CLI with its key-holder sentence; the contract models.

Tests: `OpaqueReplay.*` (DB-free, `test_opaque_replay.cpp`), `OpaqueRecoverDbTest.*` (`test_opaque_recover_db.cpp`, the
publisher suite's single-database setup: acceptance 2 from a dump after total loss (another node: canonical) and over
the link (same server: salvage), by every file's content hash and the tree; acceptance 3: an older head, another hash, a
broken parent (publisher, `check` and recovery), tampered bytes (hash, then VHF1), a missing object (head, an older
generation, `incomplete_through`), truncated and malformed archives and a damaged member; an interrupted recovery, an
existing uid or name, a wrong seed, an unaccepted copy, the link down, an agent; the CLI from the link and a dump
streamed over a socketpair; after every test the capture check), `SqlDeployerHistoryDb.OpaqueRecoverMigration189*`,
`ContractModels.VaultKeys`; through the service: `OpaquePublishServiceTest.ALinkComingUp*` and
`.AManualSyncOfACopyThatRolledBack*` (fakes: the check before any delivery, a rolled-back or diverged host stopped for
a person, a manual sync that stays failed) and `OpaquePublisherDbTest.TheServiceChecksACopyForReplay*` (the database
backend: the row failed, the record kept, nothing sent, the finding at once, a manual sync still failed).

## Orphaned copies and claiming over the link (#554, `mirror/opaque/Orphans.hpp`, `ClaimToken.hpp`, `ClaimEnvelope.hpp`, migrations 192-193, 195)

Product owner's decisions, 2026-12-09 (#554 comments "adoption" and "orphaned copies, claiming and retention"); outcome
2 ("restore onto the claimant"), with `--keep-copy` ("Keeping the copy" below); 2026-12-10 "Yes, wrap it to the kit" (a kit alone claims: the
claim envelopes). The verifier's construction is spec 03 §5.9, the envelope's §5.10.
- **Bound to the holder** (product owner 2026-12-09, migration 195; spec 03 §5.9): the token's HKDF info ends with
  `holder_fp`, the raw 32 bytes of `fingerprintOf` (Offer.hpp: SHA-256 of an attestation public key, the function
  `owner_key_fingerprint` uses) of the holder's attestation key; the claim envelope's wrap info is
  `vh.kev1.claim ‖ holder_fp ‖ prefix` (KEV1 bytes unchanged). Without it the token was the same at every holder of the
  vault, so a linked holder given a claimant's token (or able to hand out envelopes copied from another holder) could
  claim at another holder, and with `--keep-copy` re-bind that holder's copy to itself; node ids are self-chosen, so
  the pinned attestation key is the binding. Owner: `Delivery::verifier` binds to the newest key pinned for the host
  (`peer.attest_public_keys.back()`, the card's order: the key it signed with when paired), sends
  `holder_key_fingerprint` with the verifier, and re-sends when that differs from
  `opaque_link_publish.claim_holder_fingerprint_sent` (no key pinned: no verifier, as to a host without the feature).
  Holder: `verifierReceived` takes it only when it equals `ownFingerprint()`; otherwise `clearClaimVerifier` (verifier,
  fingerprint, envelopes) and `orphans::kKeyStale` (`opaque_claim_key_stale`); the publisher logs a warning, records
  the attempt as sent (no retry until the version, recipients or pin change, or a reconcile) and goes on with the
  delivery. Stored as `opaque_vault.claim_holder_fingerprint` (CHECK both-or-neither with the verifier; 195 dropped
  every unbound verifier and its envelopes) and stated in the wire listing as `holder_key_fingerprint` (claimable
  copies only; not in `toJson`, so not on ws/CLI). Claimant: `orphans::boundFingerprintOn` (the listing; not listed:
  not_found; not claimable: `opaque_claim_unverifiable`; not `isPinnedFingerprint` for the claimant's row of the
  holder: `orphans::kKeyUnpinned`, `opaque_claim_key_unpinned`, before anything is presented, nothing charged).
  `claimTokensOf` asks it lazily: after the export's keys are found, or after the envelopes arrive (so a holder
  without kit claims is still asked nothing). An envelope made for another holder is `wrap_auth_failed`, so the kit
  path refuses `opaque_claim_kit_mismatch`. A key export still presents a token per exported vault and version (the
  copy's uid is unknown before the claim's answer; narrowed by a kit's vault list): bound, none works elsewhere.
  Holder key rotation: an orphan bound to an older key stays claimable by a claimant that pinned that key; pins are set
  at pairing and never updated here, so after a holder's rotation the owner's verifiers are refused until a re-pair.
- **An orphan** (`orphans::isOrphan`): an opaque vault here that is closed, has no host row `linked` or `pending`, is not
  held by a claim in place (`Store::claimingInPlace`, the `ClaimTurn`) and not by a live claim over the link. Nothing of
  its ciphertext leaves this server to a server that has not proven the vault's key.
- **Who may see and claim** (`orphans::mayShare`): a linked server, not revoked, whose `peer.accept_vaults` is on here
  (`vh mirror accept-all <server> on`, super admins, default off; migration 163). It is the only pair-level setting in
  which the holder states that a linked server may share vaults with it (the link itself lets any linked server offer,
  each offer waiting for a super admin; `peer.sharing` is about accounts; `keep_vaults` about removals). No new
  permission. Side effect to know: it also makes this server accept that server's keyed mirror offers without asking.
  Refused `opaque_orphans_not_shared` otherwise, for the listing and for a claim.
- **The listing** (`peer.opaque.orphans`, `orphans::list`): per orphan its number here (the opaque vault id), display
  name, storage bytes, object count, retained generation count, the former owner's node id, `claimable` (a verifier is
  held), `kit_claimable` (claim envelopes too; sent only to a server whose hello names `opaque_claim_kit`, an older
  one would refuse the answer for the member) and, for a claimable copy, `holder_key_fingerprint` (this server's key
  the proof is bound to; wire only). Nothing else: no uid, hash or retention.
- **The claim envelopes before a proof** (`peer.opaque.claim.envelopes`, `orphans::claimEnvelopesReceived`): to a
  server `mayShare` allows, for an orphan only (the claim's not_found otherwise; another server's live claim
  `opaque_copy_being_claimed`), the stored envelopes and nothing else, audited `opaque.claim.envelopes` with the copy,
  `peer_id` and the count. Not charged against the claim budgets (nothing is compared). What a viewer obtains from them:
  the vault uid, the key version current when the link ended, the number of recovery recipients and their recipient ids
  (spec 03 §5.10). On the claimant: `ops::opaque_mirrors::orphans` (super
  admins, a person), ws `mirror.opaque.orphans {peer}`, CLI `vh mirror opaque orphans <server> [--json]` (text names the
  `--from-orphan` command for a claimable one).
- **The claim** (`peer.opaque.claim`, `orphans::claimReceived`): permission, then the copy (not an orphan, or not an
  opaque vault: one not_found), then the budget, then another server's live claim of it (`opaque_copy_being_claimed`),
  then the verifier (none: `opaque_claim_unverifiable`, naming `--from-held` and `vh vault opaque dump`), then every
  presented token compared with `claim::matches` (SHA-256 of the token, `CRYPTO_memcmp` with the verifier; every token
  compared whatever an earlier one gave). No match: both budgets charged, `opaque_claim_refused`. A match: one claim per
  copy (the same server claiming again replaces its own), a fresh claim uid, answered with the copy's vault uid and
  `idle_seconds`.
- **Limits** (`orphans::Limits`, in memory, the clock injected: `setClockForTesting`, `setLimitsForTesting`): 5 wrong
  presentations per copy and 10 per linked server, counted within an hour from the first, then 15 minutes refused
  without comparing (`opaque_claim_cooling_down`, the seconds left in the message); a granted claim ends after 10
  minutes unused (every read refreshes it) or with `peer.opaque.claim.end`. A restart forgets budgets and claims.
- **Audit** (ids only: the copy's vault id, `peer_id`, a reason code): `opaque.claim.refused` (denied: cooling down,
  unverifiable, wrong token), `opaque.claim.granted`, `opaque.claim.ended`. Never a token or verifier.
- **Reads under a claim** (`orphans::claimReader(peer, vault uid)`): Hosted.cpp's `objectsReceived` /
  `generationsReceived` (through `Store::objectsPageForClaim` and `generations`) and the object lane's `resolve`
  (GET/HEAD through `Store::openObjectForClaim|openGenerationForClaim`; a PUT under a claim is `not_found`). Delete,
  retention and the verifier stay `ownedBy` (the key owner only). The closed copy is served to that server only.
- **The claimant** (`ops::vault_recover` `Request::Opaque::orphan {peer, copy}`; CLI `vh vault recover --from-orphan
  <server>:<copy>` split at the last colon; ws `vault.recover` `opaque_orphan` "server:copy"): super admins, a person,
  `requireKeyMaterialAccess` and the keys step-up `vault.recover:opaque:orphan:<server>:<copy>`, as the link source.
  Tokens (`claimTokensOf`, bound as above): every key version of every exported vault with a uid (narrowed to the kit's
  vaults when it names any), newest first, at most 16. Without such a key and with a kit: `orphans::envelopesOn` (refused
  `opaque_not_supported` before asking a holder whose hello lacks `opaque_claim_kit`) and each envelope the kit's seed
  opens with the bound fingerprint (`claim::unwrapToken`, a vault the kit names when it names any) gives one token; no kit, no envelope held, or a
  holder without the feature is `opaque_claim_key_missing` naming the export ("a key export of the vault still works");
  envelopes none of which opens is `opaque_claim_kit_mismatch` before anything is presented. Tokens are hex in a
  `ClaimTokens` that `sodium_memzero`s them on destruction; an opened token is a `claim::Token` (cleansed). `recover::orphanSource`:
  staging first (one recovery at a time), `orphans::claimOn`, the answered vault uid must be one the tokens were derived
  under (else the claim is ended and refused), then `ClaimSource` (a `LaneSource` like the link source: the wire's
  listings and the lane's GET, resumed and checked the same way; a lane `not_found` is `opaque_claim_ended`) whose
  destructor ends the claim there. Slice F's recovery runs unchanged; no record of the copy here: freshness
  unverified. Report `opaque.source` `orphan`, `opaque.orphan {peer_id, peer, copy}` (model `VaultRecoverOpaque`);
  audit `vault.recover` with `peer_id` and `copy`. The holder's copy is left an orphan, unchanged, unless the claim keeps
  it ("Keeping the copy" below).
- **Outcome 1 from a linked server (claim in place triggered remotely): not built.** The keyed mirror's key delivery
  (`peer.mirror.keys`: every key version in a KEV1 suite-1 envelope to the receiving peer's pinned `wrap_public_key`,
  with its key check, attestation and attestation public key, proven by `vault::recover::prove` against the keys pinned
  at pairing) could carry the keys to the holder; the proof would have to be anchored on the copy's recorded
  `owner_key_fingerprint` (the original owner's attestation key) rather than the claimant's pins, and it would move key
  custody to a server the claimant does not run: a custody decision, left to the product owner.
- Tests: `OpaqueClaimToken.*` (DB-free, `test_opaque_claim_token.cpp`: an independent vector (bound to a holder
  fingerprint, plus another holder's token), separation by key, uid, version and holder, malformed inputs never match,
  the claim messages' allowlists), `OpaqueClaimEnvelope.AnEnvelopeMadeForAnotherHolderDoesNotOpen`,
  `OpaqueRecoverDbTest.ATokenDerivedForAnotherHolderIsRefusedByThisOne` (the relay),
  `.AClaimEnvelopeCopiedFromAnotherHolderDoesNotOpenAndNothingIsPresented`,
  `.ABoundKeyThisServerHasNotPinnedForTheHolderIsRefusedBeforeAnythingIsPresented` (export and kit, then claimed with
  the pin restored), `OpaquePublisherDbTest.TheVerifierIsBoundToTheHostsPinnedKeyAndSentAgainWhenThatPinChanges` (stale
  pin refused and dropped, not repeated, re-bound; the holder's typed refusal), `SqlDeployerHistoryDb.
  OpaqueClaimHolderBindingMigration195*`. The DB suites' host rows pin `{0x17, this node's key}` (newest last), and
  `becomeAnotherNode` appends the new key to them (in one database the holder's key changes with the claimant's), `OpaqueClaimEnvelope.*` (same file: an
  independent vector computed with Python's `cryptography`, the wrap equal to vl-keykit's KEV1 byte for byte with
  purpose 1 and `vh.kev1.wrap`, neither envelope read as the other in either direction (purpose and label), the reader's
  checks in KEV1's order, the recipients digest and the envelope members' allowlists),
  `OpaqueRecoverDbTest.AKitAloneClaims…`, `.AWrongKitIsRefusedAndNothingButTheClaimEnvelopesWasReleased`,
  `.ACopyWithoutClaimEnvelopesRefusesAKitAlone…`, `OpaquePublisherDbTest.TheClaimEnvelopesGoWithTheVerifier…`,
  `SqlDeployerHistoryDb.OpaqueClaimEnvelopeMigration193*`, `OpaqueRecoverDbTest.AnOrphanIs…`,
  `.AWrongKeyReleasesNothing…`, `.AClaimReadsOnlyItsCopy…`, `.ACopyWithoutAVerifierOrStillLinked…`,
  `.TheCliListsOrphansAndClaimsOneOverTheLink` (the recover suite's single database: the holder's row for the claimant,
  `realUidOf` mapping the copy's uid back in the claim's answer), `OpaquePublisherDbTest.TheClaimVerifierIsSent…` and
  the rotation test's verifier check, `SqlDeployerHistoryDb.OpaqueClaimVerifierMigration192*`, `ContractModels.VaultKeys`.

### Keeping the copy (`--keep-copy`, `mirror/opaque/Rebind.hpp`, migration 194)

Outcome 2's second half (product owner 2026-12-09: "may keep the holding server as its opaque copy without uploading
again"). `vh vault recover --from-orphan <server>:<copy> ... --keep-copy` (ws `vault.recover` `opaque_keep_copy`,
`Request::Opaque::keep_copy`); feature `opaque_keep_copy` in the hello. The order and each failure point (comment at the
top of `Rebind.hpp`; `rebind::setFaultForTesting` names the points):
1. Claimant, before anything is written: the holder's hello names the feature (`opaque_not_supported`, asked nothing);
   after the claim, no open core row (`OpaqueLinks::open`) or unsettled re-bind (`OpaqueRebinds::pending`) of the vault
   uid with that holder (`opaque_already_held`); the restored generation is the head (`opaque_keep_copy_not_head`);
   after the plan, no salvage (`opaque_keep_copy_salvage`, before the dry run returns: a salvage mints a fresh current
   version and re-seals every file of an unproven version under it in `startAndSalvage`, and the supplied keys are never
   stored, so the held objects and roots are not the new chain's: offer the vault afresh).
2. The restored vault's transaction (`RecoverInput::before_commit`): `rebind::record` seeds the chain
   (`OpaqueChain::seed`: head = the copy's head, its sealed root (BLAKE2b checked against the holder's hash), every
   segment it pins with bytes, every envelope kid and every content object of the plan's content: salt, file uid, size,
   the holder's hash, all `first_generation` = head) and inserts the intent (`opaque_rebind`: link uid, holder, vault,
   copy number, display name = the vault's name, size, retention = `defaultRetention()`, head and head hash, and
   `incomplete_through` = head - 1 when the copy retains older generations, which were not authenticated here). Fault
   `database`: all rolled back with the vault (nothing here; the claim ends with the source).
3. After the commit and the engine start, `rebind::finish`: fault `before_rebind`, then `peer.opaque.rebind`. The
   holder (`rebindReceived`, under one in-memory mutex): `mayShare`, the uid not fenced (`opaque_rebind_abandoned`), a
   host row with that uid for the caller answers again (idempotent), the claim live and the caller's
   (`orphans::claimedCopy`; else `opaque_claim_ended`), the tokens again (`orphans::verifyPresentation`, extracted from
   `claimReceived`: budgets, cool-down, constant time, audited and charged), the fingerprint pinned
   (`opaque_fingerprint_mismatch`); then one transaction: `Opaque::lockClosed` closed, `hostRowsLocked` none linked or
   pending (`opaque_copy_in_use`), `settleRebound` (ended -> removed, reason `rebound`, copy kept), `Opaque::rebind`
   (owner node id and fingerprint, `retention_owner`, closed_at NULL), a host row inserted `linked`
   (`OpaqueLinks::insert(txn, …)` sets linked_at for a linked row); fault `holder_database` inside. After the commit:
   the claim ends (`orphans::endClaim`), audit `opaque.claim.rebound` (ids), fault `holder_after_commit`.
4. Claimant on the answer: fault `after_rebind`, `OpaqueRebinds::complete` (one transaction: the core row `linked`, owner
   this node and `ownFingerprint()`; `opaque_link_publish` with head, head hash, incomplete_through, retention_sent,
   reconciled false; the intent deleted; fault `complete` inside), `PublishService::linksChanged`, audit
   `opaque.mirror.rebound`. Any failure of 3 or 4: `peer.opaque.rebind.state` (the holder's same mutex: its row's
   state for that uid and caller, or `unknown`, after which that uid is fenced) settles it at once (taken -> complete;
   unknown -> `abandon`: the intent deleted, `chain::forget`); when that can't be asked either, the report says
   `pending` and the intent stays.
5. `Offers::tick` calls `rebind::settle()`: each intent whose holder is up and names the feature is asked the state and
   settled, except one a recovery in this process is still finishing (`rebind::InFlight`, held from before the restore's
   commit until `finish` returns: the first two-daemon drill found the service's tick asking the holder between the
   commit and the request, the holder answering `unknown` and fencing the uid, so the re-bind was refused); a holder unlinked (revoked, gone) is abandoned (the holder's `endUnlinked` closes a linked copy of an
   unlinked server). The holder has nothing half-done: its step is one transaction and the fence makes `unknown` final
   (in memory: a restart also drops every claim, without which no re-bind is taken).
After it the copy is an ordinary linked copy: the first delivery reconciles (replay check against the seeded record,
the host's head one of the seeded chain's roots by hash, `opaque_link_object` seeded from the listing), sends the new
owner's verifier and envelopes (`claim_key_version_sent` NULL), then only the objects later generations name that the
copy does not hold; objects only older retained generations name are deleted there (those generations are recorded
incomplete). Report `opaque.kept {state linked|pending|not_kept, link, link_uid, reason, detail}` (model
`VaultRecoverOpaque`); CLI lines "kept:" / "not kept:"; the holder's `vh mirror opaque list` shows the old row
"re-bound".
- Tests (`test_opaque_recover_db.cpp`, the single database with the claimant's row pinned to this node's attestation key
  and A's own core row deleted as another server's): `.AKeptCopyIsReboundToTheClaimantAndTheNextDeliverySendsOnlyWhatChanged`
  (`settle()` leaving the intent in flight alone, then owner, open, rows, record, chain head, then one change: one
  generation, every PUT object one the copy never held),
  `.KeepingACopyIsRefusedBeforeAnythingIsWritten…` (salvage on the same node, an older generation, an open row, a holder
  without the feature, keep without an orphan; the copy byte for byte as it was),
  `.EachFailurePointOfTheReBindLeavesTheOrphanOrALinkedCopyAndIsSettled` (all six points, each on its own orphan:
  database rolled back and retried, holder_database not kept and fenced, before_rebind pending then abandoned by
  `settle`, holder_after_commit linked through the state question, after_rebind and complete pending then linked by
  `settle`; after each, exactly one of orphan or linked on both sides), `.AReBindLeftUnsettledIsAbandonedWhenTheHolderIsUnlinked`,
  `OpaqueRebindWire.*`, `SqlDeployerHistoryDb.OpaqueRebindMigration194*`.

## Ending a copy (#554 slice G1, `mirror/opaque/Teardown.hpp`, migration 190)

- **States** (190 replaced 186's unnamed state checks with named ones): core offered | linked | **ending** (open: the
  owner ended it, the host not told yet) | **ended** | declined | cancelled | expired | failed; host pending | linked |
  **ended** (the link is over, the ciphertext kept here, closed, until its operator removes it; never swept) |
  **removed** (deleted here) | declined | cancelled | expired | failed. Columns `remove_copy` (the owner's choice),
  `copy_outcome` (removed | kept | missing), `purge_copy` (core: what the vault's purge does: remove | keep; cleared on
  any transition out of offered/linked). `opaque_vault.closed_at`: a **closed** opaque vault refuses every owner
  instruction and read in the store (`requireOwner`: `opaque_vault_closed`), and `Hosted.cpp` `ownedBy` and the lane's
  `resolve` answer not_found for it before the store is asked: neither `/peer/opaque/...` nor any `peer.opaque.*` command
  serves it to anyone, its key owner included. A dump still works (operator).
- **The owner ends** (`ops::opaque_mirrors::end`, `endOnCore`): any linked core row, whatever its publish state (a
  rolled-back, diverged or missing copy included) and with or without its vault; offered is `opaque_offer_open` (cancel
  it). linked -> ending with `drop_publish`: `opaque_link_publish` and `opaque_link_object` are deleted in the same
  transaction under the row lock, and every `OpaqueLinkPublish` write first takes the row `FOR SHARE` and writes only
  while it is linked, so a delivery under way writes nothing afterwards; `publisher::noteEnded(link_uid)` stops it before
  its next instruction or object (failed `opaque_not_linked`); `PublishService::linksChanged` (the service reads
  `OpaqueLinks::publishable()`: linked rows of live vaults; a link it finds gone while its job runs is forgotten when the
  job ends). `chain::forget`: when no core row of the vault is linked any more, its chain rows go with the publisher's
  in-memory cache, under the vault's publish lock (slice E starts a chain at generation 1 when it has none, and a host
  with no head takes any first generation, so a later offer starts afresh; `DatabaseBackend::publishChain` publishes
  nothing for a vault with no linked copy). Repeating with the same choice (or after host_removed/unlinked, where none
  could be made) answers the row; another choice `opaque_copy_ending` / `opaque_copy_ended`.
  Offers sends `peer.opaque.end`; ok -> ended with the reply's copy; not_found -> ended, copy missing (the host holds no
  such copy: success); anything else retried after 5 s.
- **The host on `peer.opaque.end`** (`endReceived`, under `stepMutex`): the caller checked as the other handlers (the
  row's peer, owner node id and a pinned fingerprint, vault uid; else not_found). linked + remove: `store::remove`
  (rows, objects, generations, staged objects, backing directory; `opaque_vault_busy` during a dump, retried by the core)
  -> removed; linked + keep: `store::close` -> ended (kept). pending -> cancelled. Anything else answers its settled state.
- **The host's operator removes** (`ops::opaque_mirrors::remove`, `removeOnHost`; super admins): linked or ended rows
  (pending `opaque_offer_open`, others `opaque_copy_not_held`, removed answers itself), never waiting for the owner. Told
  (`notify`, `peer.opaque.removed`) only when the row was linked and the peer is not revoked. The core's
  `removedReceived`: linked -> ended `host_removed` (publishing stopped as above), ending -> ended (copy removed).
  Health `system.storage.opaque_copy_removed` (`OpaqueLinks::removedByHost`, error, at once; cleared when the row is
  swept or a newer core row of that vault uid and peer is linked). `ops::vaults::remove` and `removalPlan` refuse an
  opaque vault first with the gate's `opaque_vault`, naming `vh mirror opaque remove <link>` (the CLI's `vh vault
  delete <id>` reaches it before resolving the vault); #553 refused it already, with "serve it as a vault".
- **A cancel crossing an acceptance**: `answerReceived` answers "accepted" for a row that is missing, or was never linked
  and is not offered, with `opaque_offer_withdrawn`; the host's Offers step calls `withdrawnOnHost`: no object and no
  generation -> `store::remove`, row cancelled (`cancel_crossed_accept`); holding anything -> closed, row ended (kept).
- **Unlinking** (`endUnlinked`, from Offers for `OpaqueLinks::openOfUnlinkedPeers`): offered/pending cancelled (unlinked);
  core linked -> ended unlinked (publishing stopped); core ending -> ended `unlinked_before_told` (the host keeps its copy
  until its operator removes it); host linked -> closed, ended unlinked (kept). Nothing deleted implicitly.
- **Deleting a vault with copies** (`ops::vaults::remove`, `Remove::opaque_copies`, ws `storage.vault.remove`
  `opaque_copies`, CLI `vh vault delete --remove-copies|--keep-copies`): offered or linked core rows need a choice
  (`opaque_copy_choice_required` naming the links; a person only; remove binds the data-destroy target `:opaque-copies`).
  Recorded on the rows (`purge_copy`, `recordPurgeChoice`), changeable during the window, cleared by
  `vault::retention::restore` (`restored`); while pending deletion the vault's links are not published to (and not in
  the behind finding). `retention::purgeOne` calls `endForPurge`: remove -> `endOnCore(remove, reason vault_deleted)`,
  keep (or nothing recorded) -> the row stays linked with `vault_id` NULL, its record kept, so `vh vault recover
  --from-copy` still works and `end` (super admins) ends it later; offered -> cancelled.
- **Who**: end as offer/cancel (super admins when the vault is gone), remove super admins; never an agent, scoped or
  relayed device. Step-ups (console): `mirror.opaque.end:<link>` data.destroy with remove_copy only, as `mirror.cancel
  --remove-copy` for a keyed mirror's copy; `mirror.opaque.remove:<link>` data.destroy, as removing an orphaned keyed copy.
  A full-access, directly connected paired device's own session satisfies both (2026-12-09, see Surfaces above).
- Tests: `OpaqueTeardownDbTest.*` (`test_opaque_teardown_db.cpp`, both ends in one database through the wire and lane
  seams, uids mapped: end + remove then the same vault offered, accepted and published from generation 1; end + keep,
  closed for the lane and the commands, dumped, a new offer `opaque_vault_exists` until removed; a failed copy, a host
  down, no such copy; a delivery ended mid-flight writing nothing; the operator's removal, the owner told, the finding,
  `vh vault delete` refused; the crossing cancel (empty and holding data); unlinking at both ends; vault deletion keep,
  restore, remove; who may and the step-ups; CLI, ws and models), `SqlDeployerHistoryDb.OpaqueTeardownMigration190*`,
  `OpaqueMirrorWire.*`, `PeerRouting.*`, `UsageContract.*`, `ContractModels.*`.

## How long a copy is kept (#554 retention, `mirror/opaque/Retention.hpp`, migration 196)

Product owner's decisions, 2026-12-09 (#554 comment "orphaned copies, claiming and retention", and in the session:
"specify at both device pair and per vault mirror level"). Built 2026-12-09 for opaque copies; keyed mirrors (part 2 of
the brief) are not built here (see "Not built").
- **Settings.** Per linked server: `opaque_peer_retention` (one row per peer, written only once a super admin sets
  something; `db::query::mirror::OpaqueRetention`): `ask_days` (as key owner; NULL off), `keep_removed` (as holder;
  false), `own_days` (as holder; NULL none, 0 a zero-length period), `at_end` (as holder; `hold`). Per copy: core
  `opaque_link.retain_days` + `retain_days_override` (the copy's own ask; NULL with the override is off); host
  `opaque_vault.keep_removed`, `own_days` + `own_days_override`, `at_end` (NULL / no override: the linked server's).
  The owner's ask as received: `opaque_vault.owner_retain_days` (host row `opaque_link.retain_days` before acceptance).
- **The policy** (`retention::resolve`, pure; `policyOf(copy)` reads the copy and the linked server of its newest host
  row): each part copy > server > default, with its source; period = the longer of the owner's ask and the holder's own,
  none if neither; `discard_at` = `closed_at` + days only when closed, a period applies and `at_end` is discard;
  otherwise a closed copy is `held()`. Defaults give no date to any copy: nothing differs from before.
- **The ask on the wire** (feature `opaque_retention` in the hello; neither member sent or reported without it):
  `peer.opaque.offer` `retain_days` (Days, 0 off; computed at send time, `retain_days_told` recorded when the offer is
  acknowledged), `peer.opaque.retention` `retain_days` (`retention` became optional; at least one of the two; the
  offer service's `retention::tellAsks()` sends it alone when `retain_days_told` differs from `askOf(link)`, 30 s
  between attempts, an hour after not_found; nothing extra with defaults) and `peer.opaque.end` `retain_days` (the ask as
  it stands at the end). Kind `Days` = 0..`kMaxRetainDays` 36500.
- **The holder's report** (`retention::reportOf`: `keep_removed`, `retain_days` (absent: none), `at_end`) in the replies
  of `peer.opaque.generations` (never to a claimant), `.retention` and `.end` (+ `discard_at` for a kept copy), only to
  a caller naming the feature. The core records it (`OpaqueLinks::recordReport`: `holder_*` columns,
  `copy_discard_at` for an ending/ended row) from every delivery's `checkHost`, each ask's answer and the end's answer
  (`endTold(link, copy, report)`). `retention::reportFrom` parses defensively (anything malformed is no report).
- **keep_removed on the holder** (`Teardown.cpp endReceived`): a linked copy whose owner asks removal is closed instead
  (row `ended`, `remove_copy` true recorded, `copy` kept, detail says why), the clock starting at the close; the owner's
  row ends `kept` with the date or held, and its `vh mirror opaque info` says so. An unlink, `--keep-copy` and a
  crossing cancel close copies as before.
- **The sweeper** (`retention::sweep(now)`; `sweepIfDue()` from `Offers::tick` at most once a minute, the first tick
  after start-up included): every closed copy (`OpaqueRetention::closedCopies`) whose date is at or before `now`, under
  `stepMutex()`, through `orphans::discardIfOrphan` (closed, no host row linked or pending, no claim in place, then the
  claims' lock held while it runs, so no claim over the link is granted meanwhile; a claim already granted keeps it):
  `store::remove` (refused while a dump or claim in place holds it: `waiting`, retried next sweep), then each `ended` host
  row of it `removed` with reason `retention_expired`, nobody told; audited `opaque.copy.discard` (copy, peer, reason,
  days, closed_at, discard_at, counts). A re-bound copy (`--keep-copy`) is open again: no date.
- **Surfaces.** `ops::opaque_mirrors::retain(actor, ref, Change)` (a core row only `ask`; a host row only its own
  policy; Invalid otherwise; `opaque_copy_not_held` for a host row without a copy), `retainDefault`/`setRetainDefault`
  (peer): super admins, a person. The data-destroy step-up in the console only when `at_end` turns to discard:
  `mirror.opaque.retain:<link>`, `mirror.opaque.retain_default:<peer id>` (no device-session exception: a paired
  Desktop is asked as for any other data.destroy action). Audited `opaque.retention.copy`, `opaque.retention.server`.
  ws `mirror.opaque.retain {link, ask_days?, keep_removed?, days?, at_end?}`, `mirror.opaque.retain_default {peer}`,
  `mirror.opaque.retain_default.set {peer, ...}` (`retention::changeFrom`: days or a word: off/none/default; models
  `OpaqueCopyRetention`, `OpaqueCopyPolicy`, `OpaqueServerRetention`; `OpaqueMirrorLink.retain`); CLI `vh mirror opaque
  retain <link> [--ask d|off|default] [--keep-removed on|off|default] [--days d|none|default] [--at-end
  discard|hold|default]` (no option: show) and `vh mirror opaque retain-default <server> [...]`. Visibility: the row's
  `retain` (`retention::linkJson`) in every `OpaqueMirrorLink` and the CLI text; `Orphan.discard_at` (holder's list, the
  wire's OrphanList `discard_at` to a feature-naming caller, `vh mirror opaque orphans` "discards it at" / "held there");
  `Readout.discard_at` (filled by `ops::opaque_vaults`; `vh vault opaque info` "closed: ...").
- Tests: `OpaqueRetentionDbTest.*` (`test_opaque_retention_db.cpp`, the teardown suite's single database: defaults,
  the ask with offer/change/default/end and the report, keep_removed with the date shown to the owner, the sweeper
  (zero-length period, the clock moved, held, linked, a claim in place), the orphan listing and read-outs, who may and
  the step-up, CLI and ws with the contract's models), `OpaqueRetentionPolicy.*` and
  `OpaqueMirrorWire.RetentionCrossesOnlyAsDaysFlagsAndCodes` (DB-free), `SqlDeployerHistoryDb.OpaqueRetentionMigration196*`.

## Proven on real daemons (`vhh drill opaque`, 2026-12-09)

Two private daemons linked by the real pairing, over the real device listener, TLS 1.3 pin, link service and process
restarts, plus a third that never linked (`.claude/context/testing.md`, "Opaque copy drill"). It showed, 53 checks in
about 103 s with 300 files (49 before the claim step): an offer, its pending row with the boundary and the acceptance; the publisher service
delivering a first copy about 4 s after the offer with no manual sync, the host holding exactly the objects the head
names (301 contents for 301 non-empty files, none for the empty one, a segment and an envelope) and no file or folder
name or content marker anywhere in its backing store, database dump or logs; the gate's `opaque_vault` (exit 77) for
`vh fs ls|get` and `vh vault delete`; one lane connection per delivery or recovery (the first delivery 304 requests over
1 connection, the whole run 1,236 requests over 7, nothing resent); changes as new generations on their own, objects
past the copy's retention deleted there; a host killed and back (behind for a transport reason, current again, the
replay check logged on link-up before the delivery); a host rolled back with its rows and directory gives
`host_chain_rolled_back`, nothing sent, the finding and a manual sync still failed; end with remove and a new offer
published afresh from generation 1; a dump recovered canonically on a server that never linked (the tree by content
hash); a purge with the copy kept and a salvage recovery over the link on the owner's own server; the host's removal
(`host_removed`, `opaque_copy_removed`); an unlink leaving the host's copy closed; the host claiming that kept copy with
the kit (`vh vault recover --from-held`, step 13), its vault equal to A's tree byte for byte (312 entries) and the opaque
copy gone (rows, directory), its row `claimed`; that claim needed `--salvage` (the drill retries with it), most likely
because the kit still pins the vault as it was before step 10's salvage recovery (its origin vault id), not checked.
The orphan step (13, added with the claim verifier; 61 checks in about 157 s): D, a fourth server paired with B, got
`opaque_orphans_not_shared` until B ran `vh mirror accept-all <D> on`, then saw the copy with exactly the seven facts;
another vault's key export was `opaque_claim_refused` with no grant in B's audit trail and B's copy unchanged; the kit
alone `opaque_claim_key_missing`; the kit with A's key export restored A's tree byte for byte (312 entries) on D, B's
copy unchanged and closed, each grant audited and each claim ended by D. It too needed `--salvage` (two grants: the
refused canonical attempt and the salvage), likely for the same reason as step 14's, not checked. Defect found and fixed: the service's
loop slept through the wake-up of a finished job (above, "Link up"). Nothing the drill showed contradicts this record
otherwise.

The kit and keep-copy steps (2026-12-09, after the claim envelopes and `--keep-copy`; 66 checks in about 154 s): D saw
`kit_claimable`; a wrong kit was `opaque_claim_kit_mismatch` with only an `opaque.claim.envelopes` audit on B; the kit
alone restored A's tree on D, canonical once step 12 pins the kit again to the vault step 10's salvage left (before
that, every claim of it was a salvage, as noted above: confirmed); D deleted that vault and claimed again with the kit
and `--keep-copy`: canonical, kept `linked`, B's copy open and owned by D with one row linked to D and the old one
`rebound`; a change on D reached B as the next generation with 2 objects sent (306 held), both new there; D ended it
`--keep-copy` and B claimed the orphan in place with D's change in it. Defect found and fixed: the offer service's
`settle()` asked the holder between the restore's commit and the re-bind request, the holder answered `unknown` and
fenced the uid (now `rebind::InFlight`).

## Not built (later slices of #554)

Adoption after a re-pair (decided 2026-12-09: not built). Keeping a copy after a salvage or of an older generation
(refused: offer the vault afresh). Triggering a claim in place from a linked server (outcome 1 remotely; above). Retention of
keyed (standard) mirrors' orphaned copies (part 2 of the retention brief: the mirror node's own days and end choice, the
core's ask travelling with `peer.mirror.offer`) is not built; opaque copies' retention is ("How long a copy is kept"). Claiming from the console. A console recovery flow (the server refuses `vault.recover` to the browser; recovery is
`vh vault recover --from-copy|--from-dump|--from-held`). Slice H built the console's offer and end dialogs and the user
guide.

## Known limits

- The object lane keeps one connection per delivery or recovery, up to the host's 1,000 requests a connection
  (`kMaxRequestsPerConnection`). Measured in the fake (2026-12-09, `HandlerTransport` applying the session's keep rule):
  a first publish of 1,000 small files made 1,002 lane requests (1,000 contents, 1 segment, 1 generation) over 2
  connections, where it had made 1,002 (plus 3 instructions on the link's ws either way). Between two real daemons
  (`vhh drill opaque`, 2026-12-09): 304 requests over 1 connection for a first publish of 301 files, nothing resent. An answer given before a
  PUT's body (already_held, a refusal, a replayed generation) closes the connection, so each such answer costs the next
  request a new connection; a pause of more than 20 s between requests (hashing a large file,
  waiting on a ws instruction) costs one new connection. The keyed sealed lane still makes one connection per request.
- A generation's introduced-ids list is at most 32 MiB (about a million ids): the publisher introduces the rest of a
  larger upload in later generations, so those objects stay staged on the host until then.
- A copy catching up gets intermediate generations whose content objects this server no longer holds (a file
  overwritten since) without them: those generations are recorded (`incomplete_through`) and never shown as restorable
  in full; the head is always sent whole. The host can't see this (it can't read manifests).
- An owner changing `vaults.opaque.retained_generations` reaches copies without a per-link retention at their next sync. Busy answers ask for a fixed `Retry-After: 30`. Damaged held bytes answer 500
  `opaque_bytes_damaged`. No quota or space check on lane puts (the offer checked space once).

- A link ended on the core (`ending`) stays open until its host answers: a new offer of that vault to that server is
  refused `opaque_already_held` meanwhile. A host unreachable for good is resolved by unlinking the pair.

## Open

- mirror.add's own rule (`ops::mirrors::requireManager`) asks `vault.roles.assign` with no target subject, which the
  role-assignment guard (`rbac/resolver/vault/policy/Roles.hpp`) never grants to anyone but a super admin, so only super
  admins can start a keyed mirror today (fails closed). The opaque offer asks it with the peer as the subject.

