# 04. Opaque vaults: one key owner, ciphertext-only copies downstream

Status: the server half is built (#553, #554; epic #552); the Desktop halves are not (§9). This spec replaces the
sealed-vault design (#329 workstream 4, #378, #379), which is superseded and kept in git history only: nothing of it was
built, and none of its terms, formats or refusal codes apply (§10). Uses VHF1 ([02](02-authenticated-file-format.md)),
the encrypted manifest and KEV1 ([03](03-metadata-recovery.md)) and the opaque layout's content hash
([01](01-provider-blind-storage.md)) unchanged: the design adds no cryptography and no format.

The behaviour recorded here is the code's, as `.claude/context/opaque-vaults.md` (the hosting node) and
`.claude/context/opaque-mirror.md` (the copy between two servers) describe it; where this spec and they differ, they
are right and this spec is out of date. The user guide is `docs/mirroring/opaque-copies.md`; the claims are spec 05.

## 1. Decisions (product owner, #552, 2026-12-07, unless marked)

- **One node owns a vault's keys.** That node is a Vaulthalla server or a Vaulthalla Desktop acting as a light node
  (§2). Whoever owns the keys owns the vault. More devices or people means a server as the key-owning core, where they
  are ordinary accounts under the existing permissions.
- **Any node downstream of the key owner may hold the vault as an opaque vault:** ciphertext only, no usable keys,
  almost no function. It reuses what exists: the opaque layout and VHF1, the encrypted manifest, and the mirror link's
  pairing, trust handshake, transport and sequencing.
- **No membership chain, no device list, no approval ceremony.** Removing a device is not a feature; changing who holds
  the keys means rotating them.
- **Old state must not pass as current.** A node without keys can't forge a manifest but could replay an older one. The
  key owner numbers each manifest generation and remembers the latest. A key owner rebuilt from nothing can't detect a
  replay unless a checkpoint was kept elsewhere; that limit is stated (§6), not hidden.
- **The hosting node accepts a new manifest generation only if it follows the current one**, from the first version,
  so that a second writer can be added later without a format change. Refined on #554 (2026-12-08): a vault with no
  generation yet takes any first number (§4.2).
- **The key owner drives deletion and retention.** The hosting node can't tell what is garbage.
- **Not in scope (#552):** end-to-end vaults shared between different people without a server core; per-device
  revocation.

## 2. Terms (settled, #555)

| Term | Means | Where it is used |
|---|---|---|
| **Key owner** | the one node that owns a vault's keys: "the server that owns the keys" in user text | everywhere |
| **Opaque vault** | the vault kind on a node that holds another node's vault as ciphertext only (`vault.type = 'opaque'`) | `vh vault opaque`, the console's Opaque vaults list, the `opaque_vault` refusal, operator docs |
| **Opaque copy** | an opaque vault a server core publishes to a linked server, seen as the relationship between the two: offered, accepted, published, ended | `vh mirror opaque`, the console's Opaque copies panel, `docs/mirroring/opaque-copies.md` |
| **Host** | the node that holds an opaque vault: "the server that holds the copy" in user text | everywhere |
| **Mirror** | the keyed mirror: the other server receives the vault's keys and may work in it (`design/peers/mirror.md`). Not an opaque copy | `vh mirror`, `docs/mirroring/` |
| **Desktop-held vault** | a vault whose key owner is a Vaulthalla Desktop (formerly "Desktop-only vault") | Desktop, specs 03, 05, `design/core/` |
| **Light node** | Vaulthalla Desktop doing for its Desktop-held vaults the work a server does for its own (previews, details, search), with nothing derived leaving the Mac unencrypted (Desktop #153) | Desktop, this spec |

There is no separate name for the encryption of a copy: an opaque copy carries the vault's own VHF1 objects, encrypted
manifest and KEV1 envelopes, so user text says "opaque copy" and "mirror" and never "encrypted mirror". Retired, not to
be used for anything: "sealed vault" (any spelling) and "Desktop-only" for a vault or a mode. "Sealed" keeps its
cryptographic meaning (bytes sealed under a key, a secret sealed by the TPM or Secure Enclave, the keyed mirror's sealed
lane).

## 3. Threat model

| Adversary | Can | Cannot |
|---|---|---|
| The host's operator, a compromised host daemon, its database or a thief of its disk or backups | see what §4.1 lists; delete the copy, refuse to serve it, serve an older generation or another chain; dump it | read content, file or folder names, paths or the manifest; obtain a usable key; forge a generation or an object the key owner accepts; learn user names or who uses the vault |
| A party on the link | traffic analysis | read or alter anything: the link is the mirror link's TLS 1.3 with pinned keys (`design/peers/link.md`) |
| The key owner's operator | everything: it holds every key while the vault runs, as for any server vault (spec 05 §1) | — this design moves no trust away from the key owner |
| The holder of the customer's recovery kit or key export | rebuild the vault from a copy (§7) | — this is the intended recovery path |

**Not addressed:** sizes, counts and timing (§4.1), availability, a compromised key owner, a key owner rebuilt from
nothing being served an older generation it can't tell from the newest (§6).

## 4. The opaque vault on its host (#553, #554 slice A)

### 4.1 What the host holds and sees

The boundary is named on the wire (`opaque.v1`, `mirror/opaque/Wire.hpp`): the host holds ciphertext, sizes, hashes,
the vault's display name, the key owner's node id and key fingerprint; never usable keys, names or paths. In detail:
the vault's VHF1 content objects, its encrypted manifest generations (roots and segments) and its KEV1 recovery
envelopes (wrapped to the customer's recipients, exactly as an encrypted bucket holds them); each object's size,
BLAKE2b-256 hash and the key owner's sequence number; when each object and generation arrived; the retention the key
owner asks for. Through the VHF1 headers it can also see key version numbers and the same file uid across a file's versions. The
store's logs and audit name object ids and generation numbers only.

### 4.2 The store (`vault/opaque/Store.hpp`)

- **A flat store.** Objects by id (`objects/<id>`), manifest generations by number (`manifests/<n>`), received into
  `.staging/`, verified (exact size and hash) and renamed into place; written once, never in place. No file tree, no
  engine, no keys.
- **Generation order.** A vault with no generation takes any first number (generation 1 never with a parent; a later
  first one with or without, recorded unverified); after that only head + 1 naming the head's hash. A refusal says
  replay, conflict, out_of_order or stale with the head and its hash. The objects a generation introduces must already
  be staged.
- **Retention.** The key owner states how many generations it wants kept (1 to 1000); the host keeps the smaller of
  that and its own ceiling (`vaults.opaque.max_retained_generations`). The effective number is computed at every
  read-out and prune, never stored.
- **Deletion is the key owner's.** Nothing on the host sweeps or deletes an object: only the key owner's deletion
  instruction removes one, and removing the whole opaque vault (§8). Pruning a generation never removes an object.
- **Every owner instruction is checked against the recorded key owner** (node id, and on the link a pinned key
  fingerprint) before anything else.

### 4.3 What the host can do with one

Show its read-outs (display name, uid, key owner, storage used, object and staged counts, last generation, retention:
`vh vault opaque list|info`, ws `vault.opaque.*`, the console), and dump it: one ustar archive of every object, every
generation and an index of their sizes and hashes, written nowhere on the host (`vh vault opaque dump`; super admins,
never an agent). Everything else refuses with one typed refusal, `opaque_vault` (ws code, CLI exit 77, HTTP 403, FUSE
EPERM), applied centrally: no file listing, previews, search, FUSE, S3 gateway, shares, sync, key operations or vault
lists see it (`vault/opaque/Gate.hpp`).

## 5. The opaque copy between two servers (#554 slices B to E2)

- **Offer and acceptance.** The key owner offers a vault to a linked server (`peer.opaque.offer`, capability
  `opaque_copy` in the hello); the host takes the key owner's node id from the authenticated peer row, never from the
  payload, checks the stated key fingerprint against the keys pinned when the servers were linked, and waits for a super
  admin. Accepting creates an empty opaque vault. Nothing accepts on its own.
- **One choke point.** Every message is built and parsed against a per-command allowlist of member kinds (ids,
  hashes, numbers, flags, one free-text display name). No other payload exists.
- **Bytes travel on the object lane** (`/peer/opaque/<vault uid>/o/<id>`, `/m/<generation>`) over the device listener's
  pinned TLS 1.3, with instructions (list, delete, retention) on the link's websocket.
- **The opaque chain.** The key owner publishes the vault's own encrypted manifest (VHF1 roots and segments, epoch =
  generation number) on a chain kept for its copies, separate from any bucket's chain. A generation's objects are the
  files' VHF1 content generations, the manifest segments and the KEV1 envelopes. Version history, trash and snapshots
  are not part of a copy.
- **The publisher** sends each generation after head + 1: the objects the copy lacks, then the generation, then
  deletions of objects no retained generation names. A service runs it after every change (woken by the change
  journal) and when a link comes back, with backoff for passing failures and a stop for failures that need a person.
  A generation sent while catching up may lack content the key owner no longer holds; it is recorded
  (`incomplete_through`) and never offered as restorable in full. The head is always sent whole.

## 6. Replay detection and its limit (#554 slice F)

The key owner records the hash of the generation it last saw the copy hold. On every delivery, on link-up and before a
recovery over the link it checks the host's retained generations: consecutive, each naming its predecessor's hash, and
matching the record. An older head is `host_chain_rolled_back`, another hash `host_chain_diverged`. Either stops the
copy for a person, sends and deletes nothing, and raises a health finding. The host can't forge a generation: each is
sealed under the vault's keys with its number inside.

**Limit.** After total loss (a recovery from a dump, or a key owner whose records are gone) nothing records what the
copy held last: a copy serving an older generation it still retains can't be told from its newest one. Such a restore
reports its freshness as unverified.

## 7. Recovery (#554 slice F)

A vault comes back from its copy as a local vault on the server that runs the recovery, with the customer's recovery
kit or a key export: over the link (while that server is still the key owner) or from a dump carried to a new server.
The bucket recovery's planner, D1 proofs, salvage rule and step-up run unchanged (spec 03 §6); every object is checked
by size, hash and VHF1 authentication before anything is written, and an incomplete generation is refused. An offer does
not require a recovery recipient; a copy of a vault without one holds no envelope, so its recovery after total loss
needs a key export.

## 8. Ending a copy (#554 slice G1)

The key owner ends a copy with an explicit choice: the host removes it, or keeps it closed (nothing reads or writes a
closed copy, the key owner included; its operator can still dump it). The host's operator may remove a copy at any
time, and the key owner is told. Unlinking two servers closes their copies; nothing is deleted implicitly. Deleting a
vault that has copies asks what becomes of them at the purge.

## 9. Not built

- **A Desktop-held vault hosted on a paired server** (Desktop #152): Desktop as the key owner and only writer of an
  opaque vault on a server it is paired with. No Desktop-facing ws commands for the store exist yet.
- **Desktop as a light node** (Desktop #153): local previews, details and search for Desktop-held vaults. It is
  Desktop's own work, tracked in its repository; nothing of it is in this one.
- **Desktop-to-Desktop sharing** (Desktop #154), last and with extra scrutiny.
- **Relay:** a host passing its ciphertext on to a storage provider or another opaque node.
- **Adoption:** re-binding a copy to a rebuilt key owner, or a recovered vault to its copy. Decided against for a kept
  copy (remove it and offer again).
- **A second writer**, which the generation rule leaves room for; quotas or space checks on puts after the offer's;
  a sweep of files left by a crash between rename and row.
- **Claims** for any of the above: spec 05 gives them none until they ship.

## 10. What the superseded sealed-vault spec promised that this design does not do

None of these exist, and none is planned under #552: a signed membership chain of devices with SAS-verified approvals;
device key grants (KEV1 suite 2 stays a format value with no writer here, spec 03 §5.2); per-device removal; encrypted
file names (`name_ct`, `name_token`) and uid paths in a server's database (an opaque vault has no file tree at all);
`vault.trust_model`; a `sealed_vault` refusal code (the refusal is `opaque_vault`); pre-sealed uploads through the
resumable upload path; client-side conversion of a server vault; multi-user membership and browser access through a
passkey-derived key. Its single-owner, ciphertext-only server and its refusal of plaintext features carry over in the
form above.

## 11. Tests

The suites are listed with the code they cover in `.claude/context/opaque-vaults.md` and
`.claude/context/opaque-mirror.md`: the store and its read-outs (`OpaqueVaultDbTest.*`, `OpaqueVaultReadoutsDbTest.*`,
`OpaqueDumpArchive.*`), the wire, lane, publisher, service, replay, recovery and teardown suites (`OpaqueMirrorWire.*`,
`OpaqueLane*`, `OpaquePublisher*`, `OpaquePublishService*`, `OpaqueReplay.*`, `OpaqueRecoverDbTest.*`,
`OpaqueTeardownDbTest.*`), each with a capture check that no name, path, plaintext or key byte crosses the link, and
the two-daemon drill `vhh drill opaque` (`.claude/context/testing.md`).
