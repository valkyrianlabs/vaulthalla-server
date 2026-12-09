# Opaque copies: the offer handshake and the object lane (#554 slices B+C and D, epic #552)

A server that owns a vault's keys (the **core**) offers the vault to a linked server (the **host**), which will hold it
as ciphertext only, as an opaque vault (`.claude/context/opaque-vaults.md`). This slice is the permission and the
handshake: after it, an accepted offer leaves an **empty** opaque vault on the host and a `linked` row on both servers.
Slice D adds the object lane the bytes will travel on ("The object lane" below); nothing sends over it yet (the
publisher is slice E). Plan of record: the last comment on #554 (slices A to H).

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
- `Router::isPeerWireCommand` admits exactly these three (fail closed; `OpaqueMirrorWire.EveryCommandIsAPeerWireCommand`).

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
  instruction on the link's ws (`peer.mirror.*`) and only bytes on HTTP, so these belong to the publisher slice's
  `peer.opaque.*` commands.
- Tests: `OpaqueLaneAddress.*`, `OpaqueLaneMapping.*`, `OpaqueLaneClient.*` (DB-free, `test_opaque_lane.cpp`, scripted
  transport) and `OpaqueLaneDbTest.*` (`test_opaque_lane_db.cpp`: the client through a transport that calls the
  handler functions as the session does, against the store; no socket). The one real boundary, opt-in:
  `OpaqueLaneRealBoundaryDbTest.*` (`test_opaque_lane_socket_db.cpp`: the device listener over TLS 1.3, the session's
  100 Continue and `HttpTransport`), skipped unless `VH_LIVE_TESTS=1` (no credential needed):
  `VH_LIVE_TESTS=1 bash bin/tests/run_unit.sh -- --gtest_filter='OpaqueLaneRealBoundary*'`.

## Not built (later slices of #554)

The publisher that sends objects and manifests over the lane (E), recovery and replay detection (F), removing an
accepted copy, link teardown, adoption after a re-pair, vault deletion's remove-or-keep (G), the console's offer dialog
and user guide (H).

## Known limits

- The object lane makes one connection per request (Connection: close), as the keyed sealed lane does, so every object
  costs a TLS handshake; to be measured once the publisher (E) exists.
- A generation's introduced-ids list is at most 32 MiB (about a million ids): the publisher splits a larger first
  upload across generations. Busy answers ask for a fixed `Retry-After: 30`. Damaged held bytes answer 500
  `opaque_bytes_damaged`. No quota or space check on lane puts (the offer checked space once).

- A cancel that crosses an acceptance in flight (the core cancels while the host's super admin accepts) leaves the
  host's empty opaque copy `linked` while the core's row is `cancelled`; the host's answer then finds no open row on
  the core. The teardown slice (G) resolves it; until then the host keeps an empty vault that nothing writes to.
- An owner changing `vaults.opaque.retained_generations` later does not reach existing copies: the number is the one
  the offer carried (a later slice sends `setRetention`).

## Open

- mirror.add's own rule (`ops::mirrors::requireManager`) asks `vault.roles.assign` with no target subject, which the
  role-assignment guard (`rbac/resolver/vault/policy/Roles.hpp`) never grants to anyone but a super admin, so only super
  admins can start a keyed mirror today (fails closed). The opaque offer asks it with the peer as the subject.

