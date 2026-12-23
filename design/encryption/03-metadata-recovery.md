# 03. Encrypted metadata recovery: the bucket is enough

Status: design for review (#329, workstream 3). Formats: manifest objects are VHF1 kinds 2 and 3
([02](02-authenticated-file-format.md)); key envelopes are KEV1 (§5). Vectors: `vectors.json` sections `manifest`
and `kev1`.

## 1. Decisions this spec encodes (maintainer, #329)

- The north star: **a fresh installation with only the customer's authorized recovery material and the encrypted
  bucket reconstructs files, names, versions and layout after the old server, database and TPM are destroyed.**
- Recovery metadata is part of the storage product: an encrypted, authenticated, self-describing manifest in the
  bucket, readable without PostgreSQL.
- Tested: missing and corrupt manifests, replay and rollback, key-version histories, snapshots, deleted and renamed
  files, recovery when the original signing hardware is gone; the integrity and anti-rollback limits of an untrusted
  bucket are stated.
- The Recovery service restores into **customer-operated** instances (spec 05).
- **D1 (#344):** on a fresh node, a key version is canonical only when its original-node attestation verifies
  against the original public key pinned in customer-held recovery material; otherwise explicit salvage and
  re-encryption. A fresh server's self-attestation never proves old provenance (§6.2).
- **D2 (#344):** customer-held recovery recipients are mandatory for managed storage before creation or writes (D2
  named sealed vaults too, a design since superseded: spec 04); recommended but optional for self-hosted BYOS when an
  independently verified key export gives a viable recovery path (§5.5).
- **D2 amendment (product owner, 2026-11-12; managed storage plan revision 4 §3.1 item 3):** for managed storage
  the requirement is met by the account recovery key the server pinned, added as the default recipient
  automatically; the creation request no longer carries a public key. Managed vaults are created local and attached
  to their bucket later (`design/cloud/managed-remotes.md`), so the rule applies at the attach (§5.5,
  `design/cloud/key-manager.md`).
- **Recovery custody amendment (#344):** "Sovereignty is the default. Custody is an option. Neither should compromise
  the other." By default, Vaulthalla recovery is independently customer-controlled. Valkyrian Labs receives no
  recovery keys or decryption authority unless a customer separately enrolls in an explicitly authorized custodial
  recovery service. D2's "do not escrow content-decryption material to Valkyrian Labs" is the default for every vault;
  custody exists only through tier C (spec 05 §3.1) after its own approval, and is **not implemented**. The formats
  are extensible for separately authorized recipients and threshold participants without a redesign (§5.2, §5.7).
- **Replay limit (#344):** an untrusted bucket can replay an older valid state unless the customer keeps an
  independent freshness checkpoint (§4.5).
- **Quality gate (#344):** `opaque_v1` creation is not offered as fully recoverable until the manifest, recovery
  recipients/exports and the catastrophic restore drill pass; until then it is staged internally (README, "Quality
  gates").

## 2. Today

| Fact | Source |
|---|---|
| The remote manifest `.vaulthalla/index-v1.json` is plaintext JSON keyed by path, with sizes, IVs, key versions, content hashes, ETags and version ids; its only integrity is an unkeyed SHA-256 over the object list | `core/src/sync/model/RemoteManifest.cpp:27-77` |
| It is a sync cache: a pass reloads the index from it when the index is empty or the ETag moved; it has no names beyond paths, no folders, modes, owners, snapshots or key history | `CloudEngine::refreshRemoteIndexFromManifestIfChanged`, `CloudEngine.cpp:411-443` |
| Vault keys exist only sealed under the host's `vault_master` (TPM2, Secure Enclave or file backend), plus whatever the customer exported | `.claude/context/key-backup.md` "Keys in one paragraph" |
| Exports carry every needed key version with its key check and a node attestation (Ed25519, seed sealed by the TPM); import restores only attested versions, everything else is salvage | `key-backup.md` "Key import (S6, D7): design, revision 3" |
| "Restoring a vault from its encrypted files alone, after the database is lost, is not possible" | `docs/vaults/secrets-and-key-export.md:180`; `key-backup.md` "Out of scope" |
| An export taken before a rotation doesn't contain the new version: until the customer re-exports, files sealed under it depend on the host alone | `vault_keys.exported_version` tracking, `key-backup.md` |

## 3. Manifest v2 (`OpaqueV1` vaults)

A copy-on-write tree: one small root that names immutable segments. The root is rewritten per publish with a
conditional PUT; segments are written once under fresh random names and collected later.

### 3.1 Objects

| Key | Kind | Encrypted under | Content |
|---|---|---|---|
| `.vaulthalla/root` | VHF1 kind 3, `object_uid = vault_uid` | current vault key version | root document (§3.2) |
| `.vaulthalla/seg/<sid>` | VHF1 kind 2, `object_uid = sid` | the key version current when it was written | segment document (§3.3) |
| `.vaulthalla/key/<kid>` | KEV1 | recipient's public key | one vault key version for one recovery recipient (§5); `kid` = base32(SHA-256(envelope)[0..16]) |
| `.vaulthalla/layout.json` | cleartext | — | `{"layout":"OpaqueV1","vault_uid":"…","format":1}`: a hint for discovery, never trusted |

Amended 2026-11-12 (as proposed in [06](06-publish-without-preconditions.md) §5): on a bucket whose probe chose the
`version_log` path these objects are PUT without conditions, and the root's provider versions are the publish log.

Documents are UTF-8 JSON. The AEAD authenticates bytes, so no canonical serialization is required; the vectors use
sorted keys without whitespace to be reproducible.

### 3.2 Root document

```json
{
  "type": "vh.manifest.root", "v": 1,
  "vault_uid": "as4f38nkrkaydxr834n3pk2xdr",
  "layout": "OpaqueV1",
  "epoch": 2,
  "prev": "<hex SHA-256 of the previous root object's bytes, or null for epoch 1>",
  "published_at": "2026-11-05T12:02:00Z",
  "producer": {"node_id": "<device_node.node_id>", "vault_id": 42, "software": "vaulthalla 1.20.0"},
  "vault": {"name": "Finance", "created_at": "…", "quota_bytes": null, "sync_strategy": "cache",
            "recovery_policy": {"mode": "provider_versioning", "retention": {"days": 90}}},
  "keys": [
    {"version": 1, "key_check": "<hex>", "attestation": {"key_id": 3, "public_key": "<b64>", "signature": "<b64>"},
     "created_at": "…", "retired_at": "…", "envelopes": ["<kid>", "…"]},
    {"version": 2, "key_check": "<hex>", "attestation": {…}, "created_at": "…", "retired_at": null, "envelopes": […]}
  ],
  "recovery_policy": {"v": 1, "threshold": null, "grants": [
    {"grant_id": "<b32>", "recipient_id": "<hex SHA-256 of the recipient public key>", "class": "customer",
     "suite": 1, "label": "Recovery kit 2026-11", "added_at": "…", "authorized_by": "<entry id or device id>",
     "revoked_at": null}]},
  "segments": [{"sid": "<b32>", "range": ["00", "7f"], "count": 4096, "object_sha256": "<hex>", "size": 391104}],
  "snapshots": [{"sid": "<b32>", "object_sha256": "<hex>", "size": 1234}],
  "stats": {"files": 7311, "dirs": 402, "bytes": 18234411231}
}
```

- `epoch` increases by exactly 1 per publish. `prev` chains roots.
- The roots and segment in `vectors.json` are reduced documents (no `vault`, `recipients` or `envelopes`): they pin
  the encryption, kinds and chain rules, not the full schema.
- `keys` is the vault's complete key history: every version any file, version or snapshot in the manifest
  references, with the version's recorded key check and node attestation (migration 113). Retired versions stay
  listed while anything references them (the same rule as `recovery_guard_retired_vault_key`).
- `segments[*].object_sha256` and `size` pin the exact segment bytes: a root can't be combined with other segments.
- Amended 2026-11-12 (as proposed in 06 §5.2, §5.5): two more members. `publish` names the bucket's publish mode
  (`conditional` or `version_log`); a reader refuses a root whose mode isn't the bucket's (`publish_mode_mismatch`).
  `writers` lists the node ids allowed to publish (one for a solo vault); a daemon not in the head's `writers` stops
  publishing the vault (`manifest_superseded`).

### 3.3 Segment documents

Entries are partitioned by the first byte of their uid (`range`, inclusive hex bounds); a segment splits when it
exceeds 8,192 entries or 4 MiB of plaintext and merges with a neighbor below 1,024.

```json
{"type": "vh.manifest.segment", "v": 1, "vault_uid": "…", "range": ["00", "7f"], "entries": [
  {"uid": "<b32>", "kind": "dir", "parent": "<b32 or null for the root>", "name": "Reports", "mode": 493,
   "owner": {"uid": 1000, "gid": 1000}, "mtime": "…", "ctime": "…"},
  {"uid": "<b32>", "kind": "file", "parent": "<b32>", "name": "Q3 board pack.pdf", "mode": 420, "mtime": "…",
   "size": 3172, "mime": "application/pdf", "format": 1, "key_version": 1, "generation": "<hex salt>",
   "content_hash": "<hex>",
   "object": {"etag": "\"…\"", "size": 3356, "version_id": "…", "storage_class": "STANDARD"},
   "versions": [{"version_id": "…", "generation": "…", "key_version": 1, "size": 3356, "etag": "…",
                 "last_modified": "…", "noncurrent_at": "…", "delete_marker": false, "origin_last_modified": "…"}],
   "names": [{"until": "…", "parent": "<b32>", "name": "draft.pdf"}],
   "trashed": null},
  {"uid": "<b32>", "kind": "symlink", "parent": "<b32>", "name": "latest", "target": "Reports/Q3 board pack.pdf"}
]}
```

- The tree is `parent` + `name` (not full paths), so renaming a folder changes one entry.
- `names` keeps prior locations for as long as provider versions of the file are retained (bounded by the retention
  window, and to 32 entries), so a point-in-time folder restore can place a file where it was at time *t*
  (`recovery.md` "Directory point-in-time restore" assumes path keys today).
- `trashed` (`{"at": …, "by": …}`) keeps files in the vault trash (`files_trashed`); purged files leave the entries,
  except as **tombstones** (`kind: "tombstone"`, uid, last parent/name, versions) while the provider still retains
  versions of their object.
- A snapshot segment lists `{snapshot id, name, created_at, members: [{uid, path_at_capture, generation,
  key_version, provider_version_id | null}]}`. Local snapshot blobs live on the host only (`.vh-recovery/`), so after
  a catastrophe a member is restorable only when the bucket holds that generation (a provider version or the
  current object). The manifest states this per member; nothing claims more.
- As implemented (#368): one snapshot per segment (VHF1 kind 2, object uid = its sid, named by the root's
  `snapshots`), immutable once written: `{"type": "vh.manifest.snapshot", "v": 1, "vault_uid": "…", "snapshot":
  {"id": 7, "name": "…" | null, "created_at": "…", "root_path": "/Reports", "members": [{"uid": "<b32>" | null,
  "path_at_capture": "…", "generation": "<hex>"?, "key_version": 1?, "provider_version_id": "…" | null,
  "restorable_from_bucket": true}]}}`. Directories and symlinks carry their own uids (`directories.uid`,
  `symlinks.uid`, migration 125) like files (`files.object_uid`); `mtime` / `ctime` are the entry's `updated_at` /
  `created_at`; a trashed file keeps its uid (`files_trashed.object_uid`) and `trashed.path` (where it was; its parent
  may be gone). Since #370 `recovery_policy.grants` lists every recovery grant of the vault (revoked ones with
  `revoked_at`, oldest first) and `keys[].envelopes` names the kids of each version's KEV1 envelopes (absent for a
  version without any); see §5.8.
- Amended 2026-11-15 ([`manifest-applier.md`](../sync/manifest-applier.md), work item 1): a snapshot record is named
  by `"uid": "<b32>"`, 16 random bytes per snapshot (`recovery_snapshot.uid`, migration 145), the same on every server
  that holds it, and records merge by uid. `id` (the producing server's `recovery_snapshot.id`, a per-server
  sequence) is no longer written; a reader still accepts a record with `id` only (written before) and keys it as
  `id:<n>`; a record with neither is `bad_snapshot`.
- No field holds plaintext content or a plaintext digest. `content_hash` is the sealed bytes' hash (spec 02 §3.8).

### 3.4 Publish protocol

1. Under the vault's pass lease, compute the changed segments. PUT each as a new `seg/<sid>` with
   `If-None-Match: *`.
2. Build the root (`epoch = known + 1`, `prev = known root hash`), seal it under the current key version and PUT
   `.vaulthalla/root` with `If-Match: <known root ETag>` (`If-None-Match: *` for epoch 1).
3. On `412 Precondition Failed`: another writer published. Load the new root, verify it (§4), merge our pending
   changes on top, retry (bounded, as `publishRemoteIndexManifestWithRetry` does today). Never overwrite blindly.
4. Record `(epoch, root SHA-256, ETag)` in `remote_manifest_state`.
5. Garbage collection (janitor, daily): delete segments referenced neither by the current root nor by the previous
   two, and older than 24 h. A reader that loaded an older root a moment ago therefore still finds its segments.

Buckets that don't honor conditional PUT (B2, confirmed live 2026-11-12) publish as [06](06-publish-without-preconditions.md) says.
Amended 2026-11-12 (as proposed in 06 §5.2): there the root is PUT unconditionally, the root's version list decides
which root won (rule C1), and a loser deletes its version and merges as in step 3; `writers` (§3.2) applies in both
modes.

Objects are always written before the manifest that references them. A crash between an object PUT and the next
publish leaves an object no manifest names (an orphan, §4.4), never a manifest entry without its object.

Publish cadence: once per sync pass that changed anything (as today, `upstream-control-plane.md` #248), and after
key events (rotation, recipient enrollment). The root carries the key history, so a rotation is recoverable as soon
as its first publish lands.

### 3.5 Costs

| Vault | Per publish | Notes |
|---|---|---|
| ≤ 8,192 entries | 1 segment PUT + 1 root PUT | today: 1 PUT of the index (`recovery.md` live measurements) |
| 100,000 entries, 1 file changed | 1 segment PUT (≈ 4 MiB) + 1 root PUT | today: 1 PUT of a ≈ 25 MB plaintext index |
| Rename of a folder with N files | 1 segment PUT (the folder's entry) + 1 root PUT | today: N PUT + N DELETE |
| GC | DELETE of superseded segments (free on S3 and R2) | versioned buckets keep them 1 day (`vaulthalla-manifest-versions`) |

## 4. Reading, consistency and anti-rollback

### 4.1 Loading a root

1. GET `.vaulthalla/root`; VHF1 open with expectations kind 3, object uid = vault uid, held key (spec 02 §3.6).
2. Apply the chain rules against what the reader knows (`remote_manifest_state` in normal operation, a customer
   checkpoint in a restore, nothing in a blind restore):

| Condition | Result |
|---|---|
| `epoch < known.epoch` | `rollback`: refuse, alert (`operator_notification`), keep the DB's state |
| `epoch == known.epoch` and hash ≠ known | `fork`: refuse, alert |
| `epoch == known.epoch + 1` and `prev ≠ known hash` | `fork` |
| `epoch > known.epoch + 1` | accept only if the chain back to `known` can be walked through retained root versions; otherwise accept with a `gap` warning (another writer published several times, e.g. a restore elsewhere) |
| no known state | accept, record |

Vectors: `manifest.chain` states every row a single root can (`fresh_restore_accepts_epoch_2`, `advance_1_to_2`,
`rollback_2_to_1`, `rollback_3_to_2`, `fork_same_epoch`, `gap_1_to_3` with no retained roots, so `"warning": "gap"`)
and both segment pins (`segment_replaced`, `segment_missing`). The walk through retained versions is tested in C++
(`ManifestChain.*`).

Amended 2026-11-12 (as proposed in 06 §5.3): on a `version_log` bucket the reader first lists the root's versions
and applies rule C1 from the known root; only a settled root becomes known, the rows above apply to the anchor, and
C1 replaces §4.2 (a)'s fallback to older provider versions.

3. Fetch every segment the root names, check `SHA-256` and size (`segment_mismatch`, `segment_missing`), open each
   (kind 2, object uid = sid).

### 4.2 Missing or corrupt manifest objects

| Failure | Recovery, in order |
|---|---|
| Root missing or failing authentication | (a) newest authentic root among the provider's versions of `.vaulthalla/root` (versioned buckets); (b) rebuild from the DB when the daemon is alive (normal publish); (c) blind rebuild (§4.3) |
| Segment missing or mismatched | (a) the segment's own provider versions (same key; immutable objects only get deleted); (b) an older root whose segment for that uid range is intact, then reconcile with objects; (c) the uid range is rebuilt blind |
| Envelope missing | another recipient's envelope, or a key export (§5.4) |
| `layout.json` missing or wrong | ignored: the layout is learned from the authenticated root |

### 4.3 Blind rebuild (no usable manifest)

List `o/`, read each object's 120-byte header (ranged GET), keep those that authenticate under a held key, and
recover them as files under `/Recovered/<file uid>` with their sizes, key versions and generations. Names and the
tree are lost in this case; content is not. This is the floor, and the drill (§7) measures that it works.

Per-object encrypted name hints (the path at last write, sealed inside each object) were considered and left out of
v1: they go stale on every rename (renames don't rewrite objects), and they add a second encrypted field to every
object. Revisit if the drill or field data show manifest loss is a realistic failure.

### 4.4 Objects vs manifest

| Situation | Normal operation (DB present) | Restore (no DB) |
|---|---|---|
| Object in `o/` that no manifest entry names | orphan from an interrupted write; the DB knows it, the next publish lists it | if it authenticates: `/Recovered/<uid>`; the restore reports it |
| Entry whose object is missing | reported, file marked unavailable; provider versions listed if any | the entry is restored as unavailable (name kept), with its versions |
| Object generation ≠ entry generation | the provider served another version: fetch by `version_id`; if that fails, report | same |

### 4.5 What an untrusted bucket can and cannot do

| Attack by someone with bucket write access but no keys | Detected? |
|---|---|
| Read content, names, tree | prevented (encryption) |
| Modify any object, header, chunk, segment or root | detected (AEAD, header tag, segment pinning) |
| Move ciphertext between files, vaults, kinds or versions | detected (header expectations, AAD) |
| Mix segments from different roots | detected (root pins segment hashes) |
| Roll back the whole vault to an older authentic root (if they kept a copy, or from provider versions) | detected by a reader that knows a newer epoch (the live daemon, or a restore with a fresher checkpoint); **not detectable by a blind restore**: it will see an older but authentic vault |
| Roll back one file to an older authentic generation | detected against the manifest (generation check) unless the manifest was rolled back too (row above) |
| Delete objects, segments, roots, envelopes | detected as missing; not preventable (availability is the provider's) |
| Withhold the newest root while the daemon is down | equals rollback; bounded by the newest checkpoint the restorer holds |

**The replay limitation, precisely.** Everything in a root, its segments and the objects it names is authenticated
under the vault key, so the bucket can't invent or alter state. But any state that was once valid stays valid: a
bucket writer who kept (or can list as provider versions) an older root, its segments and the object versions it
names can present that whole older state, and it authenticates. A reader can reject it only by comparing with
freshness information it holds independently of the bucket. Without such a checkpoint a restore **cannot
distinguish the latest state from any earlier valid state**, and it says so in its report ("freshness unverified:
no checkpoint supplied"). With a checkpoint, the restore rejects anything older than the checkpoint, and still
cannot detect a rollback to a state between the checkpoint and the true latest one. Deletion (of everything after
some point) is the same attack and is likewise bounded only by the checkpoint.

Freshness therefore needs state outside the bucket. Vaulthalla keeps it in two places:

- The daemon's DB (`remote_manifest_state.epoch`, root hash).
- **Customer checkpoints**: `{vault_uid, epoch, root_sha256, at}` recorded by Desktop with every key-backup
  confirmation (1Password item, `key-backup.md` D6) and in the recovery kit (§5.3). A restore warns when the root is
  older than the newest checkpoint supplied, and refuses without `--accept-rollback`.

**Which bucket a checkpoint is of (amended 2026-12-23).** Every bucket of a vault has a chain of its own, so a checkpoint
bounds rollback for one bucket and says nothing about another. Nothing in a root says which bucket it is in. A checkpoint
in a kit's `bucket_checkpoints` names its bucket; `checkpoint`, and the one the cloud keeps, don't: it may be of a bucket
the vault had before or got later. A restore from bucket *B*:

| The kit has | The root of *B* against it | Result |
|---|---|---|
| a checkpoint of *B* | the chain rules (§4.1), as with one bucket | `verified`; `rollback` (`--accept-rollback`: `rollback_accepted`); `fork`, always refused |
| checkpoints of other buckets only | not compared | restored, `unverified`; the report names the buckets the kit knows |
| only one without a name | its root is in *B*'s history (the same root, its successor, or the walk back reaches it) | `verified`: the hash shows it is of this chain |
| | newer epoch, and *B* keeps no roots to walk back to it | restored, `unverified`: the epochs compare only if it is of *B* |
| | older epoch | `rollback` (`--accept-rollback`: `rollback_accepted`) |
| | contradicts it | `fork`; with `--accept-rollback` restored, `unverified` |
| none | not compared | restored, `unverified` |

The last-but-one row is the one place where a fork can be accepted. Refusing it for good would lock out the honest case (the
position is the other bucket's), and until then the way around it was to edit the kit by hand. It gives an attacker nothing:
whoever can only write to the bucket can't make a root, so what is restored is some authentic state of the vault, which is what
a restore without a checkpoint gives too, and the report doesn't call it verified. Refusing first is what makes a person look
at which bucket was named.

Signing roots with the node's attestation key would add provenance, not freshness, and that key dies with the TPM;
the AEAD under the vault key already excludes everyone who lacks the key. Not in v1.

## 5. Recovery recipients and key envelopes (KEV1)

### 5.1 Why

An export is a snapshot: a rotation after the last export leaves the newest key only on the host. A **recovery
recipient** is a customer public key enrolled on the vault; the daemon wraps every key version, current and future,
to it and stores the envelopes in the bucket. The private key never reaches the daemon except during a restore the
customer runs (spec 05 §3).

This is the customer-wrapped escrow the maintainer's custody comment describes. It adds a customer-held decryption
path; it does not add one for Valkyrian Labs. Customer-controlled recipients are the default and the only recipient
class this design implements (tier A, spec 05 §3.1); restore with them needs nothing from Valkyrian Labs: no
account, payment, registration or VL infrastructure.

### 5.2 Envelope format (KEV1)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 8 | magic | `89 56 48 4B 0D 0A 1A 0A` (`\x89VHK\r\n\x1a\n`) |
| 8 | 2 | version | `1` |
| 10 | 2 | suite | `1` X25519 + HKDF-SHA-256 + AES-256-GCM (recovery recipients); `2` P-256 ECDH + HKDF-SHA-256 + AES-256-GCM (device grants: P-256 so that a Secure Enclave key can be a recipient; nothing in this repository writes it) |
| 12 | 1 | purpose | registry: `1` = a whole vault key version (32 bytes); `3` = an opaque copy's claim token (32 bytes, §5.10; its own wrap label `vh.kev1.claim`, suite 1 only); `2` and `4`-`255` reserved (e.g. a threshold share, whose payload a future spec defines) |
| 13 | 1 | recipient_class | registry: `0` = customer-controlled (recovery recipients and owner devices: every envelope this design writes); `1`-`255` reserved for separately authorized classes (e.g. custodian, threshold participant) |
| 14 | 2 | reserved | `0` |
| 16 | 4 | key_version | ≥ 1 |
| 20 | 16 | vault_uid | |
| 36 | 32 | recipient_id | SHA-256 of the recipient public key (32 raw bytes for X25519; 65-byte uncompressed SEC1 point for P-256) |
| 68 | 2 | epk_len | 32 (suite 1) or 65 (suite 2) |
| 70 | epk_len | epk | ephemeral public key, fresh per envelope |
| 70 + e | 48 | wrapped | `AES-256-GCM(K_wrap, nonce = 0^12, vault_key (32), AAD = bytes[0 .. 70+e))` |

`prefix = bytes[0 .. 70+e)`; `Z` = X25519(esk, rpk), or the P-256 shared x-coordinate; reject an all-zero `Z`.

```
K_wrap = HKDF-Expand(HKDF-Extract(salt = epk ‖ rpk, IKM = Z), "vh.kev1.wrap" ‖ prefix, 32)
```

The zero nonce is safe because `K_wrap` is single-use (fresh ephemeral key). Sizes: 150 bytes (X25519), 183 bytes
(P-256). Reader checks, in order: `bad_magic`, `unsupported_version`, `unsupported_suite`, `bad_purpose`,
`unsupported_recipient_class`, `reserved_nonzero`, `vault_mismatch`, `recipient_mismatch`, `bad_length`, `bad_ephemeral`, `wrap_auth_failed`. All primitives exist in
OpenSSL 3.0, libsodium, Python `cryptography` and CryptoKit (`Curve25519.KeyAgreement`, `P256.KeyAgreement`
including `SecureEnclave.P256`, `HKDF<SHA256>`, `AES.GCM`); HPKE (RFC 9180) was not chosen because Ubuntu 24.04's
OpenSSL 3.0 lacks it.

### 5.3 Recovery kit

Generated on a customer-controlled device (Desktop, or the offline `vh-recovery kit create` tool), never on the
server. One kit can serve many vaults.

```json
{"type": "vh.recovery-kit", "v": 1,
 "recovery_seed": "148hr6b6azfczjm7b2hs4x7hn0j",
 "vaults": [{"vault_uid": "…", "origin": {"node_id": "…", "vault_id": 42},
             "attestation_public_keys": [{"key_id": 3, "public_key": "<b64>"}],
             "checkpoint": {"epoch": 812, "root_sha256": "<hex>", "at": "…"},
             "bucket_checkpoints": [{"bucket": "photos", "endpoint": "s3.us-west-004.backblazeb2.com",
                                     "epoch": 812, "root_sha256": "<hex>", "at": "…"}]}]}
```

- `recovery_seed` is 16 random bytes, written as its 26-symbol base32 form plus one check symbol
  `alphabet[SHA-256(seed)[0] >> 3]` (27 symbols; display grouping is cosmetic). It derives the keys:
  `PRK = HKDF-Extract(salt = "vh.recovery.v1", IKM = seed)`, X25519 recipient key `HKDF-Expand(PRK, "x25519", 32)`,
  Ed25519 signing seed `HKDF-Expand(PRK, "ed25519", 32)` (the account recovery key signs its statements with it,
  `design/cloud/key-manager.md`). Vectors:
  `recovery_seed`. The public key is enrolled on the vault (`vh vault keys recipient add <vault> --public-key …`,
  or from Desktop over the paired connection, `vault.keys.recipients.add`, step-up per #325).
- `attestation_public_keys` pin the original node's attestation keys (`key_attestation_keys`), so a restore can
  verify that each recovered key version was minted by the node that owned the vault (§6.2). Desktop refreshes them
  whenever `vault.keys.status` shows a new signing key.
- `checkpoint` bounds rollback (§4.5). It names no bucket, so it is written only for a vault with one bucket.
- `bucket_checkpoints` (amended 2026-12-23; optional, the kit stays version 1) has one entry per bucket with a manifest and
  says which bucket: its name, and the host of the S3 endpoint it is reached at (`vl::keykit::endpointHost`: lower case, no
  scheme or path, a port only when it isn't the scheme's own), since two providers may each have a bucket of that name. It is
  the same bucket when the name and the host are the same; any two hosts of one AWS partition count as one, because a bucket
  name exists once in a partition (`sameBucket`). Any other host is another bucket. A reader that has the list goes by it
  and ignores `checkpoint`. An entry that isn't well formed, or a bucket listed twice, makes the kit `bad_kit`.
  - A vault with one bucket gets both: `checkpoint` exactly as before, for readers that know nothing else, and a list of
    one. Without the list a restore could never call the usual case verified (a bucket that keeps no earlier roots, several
    publishes after the kit was made), and the kit would be ambiguous as soon as the vault gets a second bucket.
  - A vault with several buckets has no `checkpoint`: an older reader would hold whatever bucket it reads to it. Without one
    it restores from each and says "freshness unverified".
  - Readers before the member ignore it (vl-keykit 0.1.0 to 0.5.0 and Desktop 0.15.1, checked against the vectors). Their
    writers drop it when they rewrite a kit: an older `vh-recovery kit add-vault` loses the list of every vault in the file.
  - The kit is a plain document with the recovery seed in it, so whoever reads the bucket names there can already open the
    vault. The names go nowhere else: not to Vaulthalla Cloud, whose enrollment gets the `checkpoint` of a vault with one
    bucket and nothing for one with several. `vault.keys.status` shows them to people with the encryption-key View permission.
  - Vectors: `vectors/recovery_kit.json` (the text, refusals, and which checkpoint applies to which bucket).
- Storage: the vault's 1Password item (D6) holds the kit; printing it is the offline alternative.

### 5.4 Key material a restore can use

| Material | Covers | Freshness | Trust anchor for D1 |
|---|---|---|---|
| Recovery seed (+ envelopes in the bucket) | every version wrapped while the recipient was enrolled | automatic | the kit's `attestation_public_keys` |
| Key export (`vh vault keys export`, Desktop's 1Password item) | the versions in that export | as of the export | the export's `attestation.public_key` (added by WS3-b: today's exports carry `{key_id, signature}` only, `key-backup.md`; an export without the public key can't anchor provenance on a fresh node) |
| Both | union | | either |

### 5.5 When a recovery recipient is required (D2)

| Vault | Rule | Enforced at |
|---|---|---|
| Managed storage (VL-managed B2), any server vault | **Amended 2026-11-12** (product owner, managed storage plan revision 4 §3.1 item 3). A managed vault starts as a local vault and becomes managed when the attach to its bucket reaches `done` (`design/cloud/managed-remotes.md`, `design/storage/attach-remote.md`). Nothing but envelopes and the layout hint is written to a managed bucket, and no vault becomes managed, until a customer-class recipient covers every key version the vault uses. The default recipient is the account recovery key this server pinned after a person confirmed its fingerprint (`design/cloud/key-manager.md`), added by the server at the attach, so no request carries a public key; without a confirmed pin the vault waits (`account_key_unconfirmed`) unless another customer recipient covers it. Removing the last recipient of a managed vault is refused | the attach (`attach-remote.md` precondition 6, re-checked at cutover), the sync pass of a managed vault (no upload without a covering recipient: `recovery_recipient_required`), recipient removal |
| Self-hosted BYOS, `encrypt_upstream=true` | recommended, optional. Without a recipient, the vault must have a **verified export** covering every needed version (`vault.keys.status`: current `exported_version`, a Desktop confirmation with a matching key check, and no `missing_versions`); otherwise status and health report `recovery_material_missing` (degraded, never hidden) and the console shows the recommendation prominently. A rotation makes an export stale, which returns the vault to `recovery_material_missing` until re-exported. | status, health, console |
| Local vaults, `transparent` vaults | the existing export guidance | — |

By default, Vaulthalla recovery is independently customer-controlled: kits are generated on customer devices
(§5.3), the server only ever receives public keys, and neither managed-storage onboarding nor account creation,
adding a payment method or upgrading Vaulthalla generates a seed or uploads a key. None of them enrolls a recipient
on its own either: a managed vault's default recipient is the account key a person confirmed for this server
(amended 2026-11-12, as in the table above). Valkyrian Labs receives no recovery keys or decryption authority
unless a customer separately enrolls in an explicitly authorized custodial recovery service (tier C, spec 05 §3.1;
planned, not implemented). The server can't verify who holds a public key, so the class in the envelope and the
root is what the customer declared and authorized; a recipient Valkyrian Labs holds is never offered as class `0`.

**Open question for the maintainer (amended 2026-11-12): local-first creation.** D2 exists so that no bucket is ever
unreadable for lack of an off-host key; that still holds, because no content reaches a managed bucket before a
recipient covers it. What local-first adds is a window: a vault switched on for managed storage runs as a local vault
with host-sealed keys only while it waits (provisioning, `payment_required`, `account_key_unconfirmed`, the cloud
down), which may last days, and a customer who chose managed storage may believe it is already backed up.
*Recommendation: status, health and the console say "not backed up yet" and why for every waiting vault; and if
local vaults may hold grants (`key-manager.md`, "Local vaults"), the pinned account key is added when such a vault is
created, so a lost `vault_master` during the window is still recoverable on the host.*

### 5.6 The same host after a TPM loss

With the database intact but the TPM state (or the Secure Enclave keys) gone, `KeyProvider::initGuarded` refuses to
generate a new `vault_master` while vault keys depend on it and throws `MasterSecretLost` (#326,
`core/include/crypto/secrets/KeyProvider.hpp`). The ways back stay what #326 lists (restore the sealed state, import
key backups) plus one: `vh vault keys import <vault> --recovery-kit <file>` unwraps the vault's envelopes from the
bucket with the kit's seed and feeds them to the normal import, which verifies attestations against this node's
own `key_attestation_keys` (revision 3, unchanged). No bucket-level restore is needed in that case.

### 5.7 Extensibility for separately authorized recipients (no implementation)

The recipient system must be able to accept, later, recipients that are not customer devices (a custodian's key,
threshold participants) without a destructive change to VHF1, KEV1 or the manifest. Checked concretely:

| Surface | How a future recipient type fits | Effect on existing data |
|---|---|---|
| VHF1 objects | content keys are independent of who can unwrap them | none |
| KEV1 | `recipient_class` (byte 13) names the class and `purpose` (byte 12) the payload type, both inside the authenticated prefix; a new suite can be added for a custodian's key type | every vault key envelope written now has class `0` and purpose `1` and stays byte-identical (vectors unchanged; the one other purpose written, `3`, is an opaque copy's claim token, §5.10, class `0`); v1 readers reject (and a restore skips, without failing) classes and purposes they don't know: vectors `reserved_recipient_class`, `reserved_purpose_threshold_share` |
| Manifest root | `recovery_policy` is versioned (`v`); each recipient is an **independently revocable grant** (`grant_id`, `class`, `authorized_by`, `revoked_at`); `threshold` is reserved (`null`); readers ignore unknown members and never use a grant of an unknown class to decrypt | none |

Revocation of a grant stops new envelopes for it. It does not revoke access the recipient already had: an envelope
it received keeps unwrapping the versions it covers, so a revocation is followed by a key rotation (and, where the
recipient could have read old data, re-encryption of that data) when the customer needs the recipient's access cut
off. Nothing here adds an API, table, billing hook or code path for custodians, and no recovery material may be
sent to Valkyrian Labs until such a service is designed, approved and explicitly enabled by the customer.

### 5.8 As implemented (#370)

- **Codecs.** The vl-keykit library (`valkyrianlabs/vl-keykit`, MIT, pinned in `subprojects/vl-keykit.wrap`; shared
  with Vaulthalla Cloud): `vl::keykit::kev1` (`wrap`, `unwrap` with the reader's checks in §5.2's order, `inspect`,
  `kid`, `skippedByRestore`; suites 1 and 2, OpenSSL 3), `vl::keykit::RecoverySeed` and the kit (`parseKit`/`toJson`).
  Every `kev1`, `recovery_seed` and `object_ids` vector passes in its suite; its `vectors/` is a byte-identical copy of
  `vectors/` here (`KeykitVectors`).
- **Grants and envelopes** (migration 127): `vault_recovery_grant` (one row per grant: `grant_id` base32, `recipient_id`,
  X25519 `public_key`, suite 1, `class` CHECKed to `customer`, label, `added_at`, `authorized_by` = `user:<id> via
  cli|device`, `revoked_at`/`revoked_by`; one active grant per recipient key) and `vault_key_envelope` (grant ×
  version → kid). `vault::envelopes` (`vault/RecoveryEnvelopes.*`) wraps and PUTs (`If-None-Match: *`) to the vault's
  own bucket through its API key; nothing else ever receives an envelope. A vault without a usable grant makes no
  request.
- **When envelopes are written.** Before a new version is committed: `EncryptionManager::prepare_key_rotation`, the
  salvage key (`mintSalvageKey`) and a vault's first key put the version's envelopes first and fail (nothing committed)
  when a PUT fails; at enrollment for every held version; and at the start of each cloud sync pass for anything still
  missing (`CloudEngine::ensureRecoveryEnvelopes`), which also asks an `opaque_v1` vault to republish its root.
- **Surfaces.** `vh vault keys recipient list|add|revoke` and ws `vault.keys.recipients.list|add|revoke`
  (`ops::recovery_recipients`). List: the encryption-key View permission, any session. Add and revoke: the Export
  permission, the local CLI or a paired device (`recipient_requires_device` for browser sessions, agents denied and
  excluded from MCP), and a `keys` step-up bound to the vault (#359; the host CLI is exempt, a device is refused until
  #361). Audit: `vault.recovery.recipient.add|revoke`. S3 vaults only (a local vault has no bucket).
- **D2 (§5.5).** `vault::envelopes::material` → `vault.keys.status` `recovery`
  (`not_required | recipient | export | recovery_material_missing`, `uncovered_versions`, `export_current`,
  `rotation_needed`) and health `vaults_recovery_material_missing` (degraded). "Verified export" is
  `vault_keys.exported_version` = the current version (the CLI's export or a device's confirmation with a matching key
  check). The managed-storage rules (recipient required at creation and for writes, last recipient not removable;
  since 2026-11-12 at the attach and for uploads, §5.5) land with managed storage itself (#375,
  `design/cloud/managed-remotes.md`), together with the pinned account key as the default recipient
  (`design/cloud/key-manager.md`; amended 2026-11-12): there is no managed storage in the server yet.
- **Exports** carry `attestation.public_key`; an import on this node requires it to be its own key of that id (older
  exports without it import as before).
- **§5.6.** `vh vault keys import <vault> --recovery-kit <file|->` (the kit is read client-side): lists
  `.vaulthalla/key/`, unwraps with the seed (another recipient's and reserved envelopes are skipped and counted), keeps
  per version only the key whose key check the vault's records name (planted keys are `ignored`), takes the attestation
  this node recorded for it (else, for `opaque_v1`, the root's key history opened with the unwrapped keys) and runs the
  normal recover rules: never a new version, never the current version moved, never a held key replaced. Recover mode
  only; audit `vault.keys.import.recovery_kit`. A kit that lists vaults but not this one is refused.
- **Kit tool.** `vh-recovery kit create|public-key|add-vault|show` (`core/main/recovery.cpp`, shipped as
  `/usr/bin/vh-recovery`): offline, writes kits with mode 0600 and never over a file; `add-vault` pins a vault from
  `vh vault keys status --json` (which now reports `vault_uid`, `node_id`, `attestation_public_keys`, `checkpoint` and
  `bucket_checkpoints`).
- **Tests.** `RecoveryRecipient.*`, `RecoveryRequirement.*`, `RecoveryNoSilentCustody.*`, `KeysImportFromKit.*`,
  `VaultKeyExportProvenance.*` (`test_recovery_recipients.cpp`, DB), `SqlDeployerHistoryDb.RecoveryRecipients*`,
  `recovery_tool` (meson). `vh vault recover` on a fresh node with the kit's pinned keys as the anchor: §6.4 (#371).

### 5.9 The claim verifier of an opaque copy (#554)

Decision (product owner, 2026-12-09, #554 "orphaned copies, claiming and retention"): when the key owner publishes an
opaque copy (`.claude/context/opaque-mirror.md`) it also stores with it the hash of a claim token derived from the
vault's key material with the existing key derivation; a claimant with the key derives the token and presents it; the
holding server compares the hash and learns nothing about the key. This section specifies that construction. It adds
no primitive, library or parameter: HKDF-SHA-256 is how KEV1 (§5.2), the recovery seed (§5.3), KAK1 and the vault label
derive keys, and SHA-256 is how a key fingerprint and a KEV1 kid are made.

**Inputs.** `K_v`, the 32 bytes of vault key version `v` (the vault's **current** version when the owner publishes);
`vault_uid`, the vault's 16-byte uid; `v` as UInt32BE; `holder_fp`, the 32 raw bytes of the holding server's
attestation key fingerprint: SHA-256 of its Ed25519 attestation public key, as the pair pinned it (the function an
opaque copy's `owner_key_fingerprint` is made with, `mirror::opaque::fingerprintOf`, whose lower-case hex is decoded).

**Derivation** (`mirror/opaque/ClaimToken.hpp`, `vh::mirror::opaque::claim::derive`):

```
PRK      = HKDF-Extract(salt = "vh.opaque.claim.v1", IKM = K_v)
token    = HKDF-Expand(PRK, info = "vh.opaque.claim.v1" ‖ vault_uid ‖ UInt32BE(v) ‖ holder_fp, L = 32)
verifier = SHA-256(token)
```

**Bound to the holder** (product owner's decision, 2026-12-09). Without `holder_fp` the token would be the same at
every server holding a copy of the vault: a linked holder H1 that receives it from a claimant (a key export's claim
presents a token for every vault the export holds; a kit's claim through envelopes H1 hands out, which H1 could have
copied from another holder H2) could present it to H2, which would release its ciphertext to a server that never proved
the key and, with `--keep-copy`, let H1 re-bind H2's copy to itself. A node id would not do: a server chooses its own
(`device_node.node_id`, a random UUID). The attestation key is what the pair pins (the peer card's
`attest_public_keys`, current and retired, oldest first): each holder gets its own token and verifier, and a token
derived for one holder matches no other holder's verifier. Who uses which fingerprint:

- **The key owner** binds to the newest attestation key it pinned for the host (the last its card listed: the key it
  signed with when the pair was made) and states it with the verifier (`holder_key_fingerprint`); it sends the verifier
  again when that pinned key changes (`opaque_link_publish.claim_holder_fingerprint_sent`, migration 195).
- **The holder** takes a verifier only when the stated fingerprint is of its own **current** attestation key; otherwise
  the owner's pin is stale and it refuses (`opaque_claim_key_stale`), dropping the verifier and envelopes it held (a
  replaced verifier is never kept). It stores the fingerprint with the verifier (`opaque_vault.claim_holder_fingerprint`,
  migration 195, both or neither) and states it in its orphan listing (`holder_key_fingerprint`, only for a claimable
  copy). The owner's delivery goes on after that refusal; the copy can't be claimed over the link until the owner pins
  the holder's current key.
- **The claimant** derives (and opens envelopes, §5.10) only with the stated fingerprint, and only when it is of an
  attestation key **it** pinned for that holder; otherwise it refuses before presenting anything
  (`opaque_claim_key_unpinned`, no wrong attempt charged; the claim in place on the holder remains).
- **Holder key rotation.** A copy whose verifier is bound to an older key of the holder stays claimable by a claimant
  that pinned that older key; any other claimant is refused as above. The owner re-sends at its next delivery only when
  the key it pinned changes, so a holder whose new key no owner has pinned keeps refusing new verifiers.

**Domain separation.** The label `vh.opaque.claim.v1` is used nowhere else; it is both the extract salt and the start
of the expand info, so the token can't equal any other value derived from `K_v`: VHF1 derives its file keys with a fresh
32-byte random salt and the infos `vh.f1.hdr` / `vh.f1.enc` ‖ header hash (spec 02 §3.3), KEV1 wraps under
`vh.kev1.wrap` from a key agreement, never from `K_v`, and the key check is BLAKE2b keyed by `K_v` over
`vh-key-check-v1` (§6.5). The vault uid and version in the info bind the token to one vault and one key version: it is
useless for any other vault, version or purpose.

**One-way.** The token is HKDF's output under a 256-bit uniformly random key: recovering `K_v` from it is breaking
HMAC-SHA-256 as a PRF. The verifier is SHA-256 of a 256-bit pseudorandom token: recovering the token from it is a
preimage of SHA-256. A 256-bit input needs no salt or slow hash against guessing (the reasoning of `tokenDigest` for
refresh tokens, `crypto/util/hash.hpp`).

**What is stored where.**

| Where | What | Never |
| --- | --- | --- |
| The key owner | nothing new: the token and verifier are derived again from the key when needed; `opaque_link_publish.claim_key_version_sent` (migration 192) records the key version the last verifier sent was derived from | the token, the verifier |
| The link | `peer.opaque.verifier {vault_uid, verifier}` (core → host, through the wire's allowlist), sent before the copy's first generation, again whenever the current key version is not the one last sent (a rotation, a salvage's fresh key) and on every delivery that reconciles; only to a host whose hello names `opaque_claim` | the token, outside a claim |
| The holding server | `opaque_vault.claim_verifier` (hex, migration 192) and `claim_verifier_at`, replaced by each new one; not accepted for a closed copy (its link ended: the last verifier is the one a claim is checked against) | anything the verifier is derived from |
| A claim | `peer.opaque.claim {copy, tokens}` (claimant → holder): 1 to 16 tokens, one per key version of the vault the claimant's material holds, newest first, compared as one attempt; with `--keep-copy`, presented once more in the same claim (`peer.opaque.rebind`, compared and budgeted the same way) to have the holder re-bind the copy to the claimant as its new key owner | |

Neither the token nor the verifier is logged, audited, put in a report or a read-out, or shown in a command's output.
Audit records of claims carry ids only (copy, linked server, reason code).

**What the holder learns.** Whether a presented token's hash equals the verifier: one bit per attempt. It compares every
presented token in constant time over the 32-byte hashes (`CRYPTO_memcmp`), whatever an earlier one gave. A matched
token proves the claimant held `K_v` (or a token derived from it for this holder); it reveals nothing about `K_v`. The
holder also sees the presented tokens themselves: tokens of other versions, and of other vaults a key export holds, are
as one-way as the matched one and useless elsewhere: the label and the info bind them to their vault and version, and
`holder_fp` to this holder, so no other server holding a copy of any of those vaults takes them. The holder never
receives a verifier for another version of an orphan (nothing is published to a closed copy). The claimant does not know
the copy's vault uid before the claim (the claim's answer states it), so a key export still presents a token per
exported vault and key version (narrowed to the vaults a kit names, when it names any). Wrong attempts are bounded (5 per copy and 10 per linked server within an hour, then a
15-minute cool-down; `mirror::opaque::orphans::Limits`), though 2^256 tokens make guessing pointless; the bound limits
noise and load.

**Rotation: re-published.** The verifier is of the current key version, so a key rotation (or a salvage, which mints a
fresh version) makes a new one, sent at the next delivery before any generation that carries the new ciphertext. Chosen
over a token stable across rotation (for example of version 1) because a rotation is how a vault's key exposure is
answered (§5.7: "a revocation is followed by a key rotation"): a token of a retired version must stop proving the vault.
Consequence: a claimant must hold the key version current when the copy's link ended. Its key export must be at least
that recent; such a claimant also holds what decrypts the copy's newest content, which is under that version after the
rotation's re-encryption.

**Which material proves it.** Every legitimate holder of the vault's keys can derive the token: the owning server, a
key export of the current version (`vh vault keys export`, Desktop's 1Password item, §5.4), and a recovery kit through
the vault's KEV1 envelopes (the seed unwraps `K_v`). In a claim over the link the vault key envelopes are in the copy
itself, which the holder releases only after a proof; so the key owner also leaves the token wrapped to the recovery
recipients, as a KEV1 envelope of its own purpose (§5.10), which the holder hands out before the proof. A copy without
such an envelope (published by a server without §5.10) still needs a key export (`opaque_claim_key_missing`, naming the
export and the two routes that need no proof over the link: a claim in place on the holder, `vh vault recover
--from-held`, and a super admin's dump there).

**A copy without a verifier** (published before migration 192, or to a host without `opaque_claim`): listed with
`claimable` false and refused (`opaque_claim_unverifiable`), naming the claim in place and the dump.

**Vectors.** `key = 00 01 .. 1f`, `vault_uid = a0 a1 .. af`, `holder_fp` = SHA-256 of the attestation public key
`03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8` (`vault/KeyAttestation.hpp`'s test vector key) =
`56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c`; `v = 3`: token
`12fd29463c9d292403662f54638acf2a32da89d9364f879dbb21907d96fc7f0b`, verifier
`4502cc4dc516f76cee82bfa790f6760375e56df9aa258bef42324e32f8fed2e1`; `v = 4`: token
`03061a4f0959e4b2a09996cd31f36798f85fea99efe732d4025e48719fdcfc20`; `v = 3` for the holder whose fingerprint is
SHA-256 of `17 00 .. 00`: token `a77057c5843c78fa3342d644e17f860f4256cb5bfe5858fe409a1294de1db207`. Computed
independently with Python's `hmac` and `hashlib` (RFC 5869 by hand; the same code reproduced the earlier, unbound
vectors first) and checked by `OpaqueClaimToken.TheDerivationMatchesTheIndependentVector`. Not in
`vectors/vectors.json`, which is a byte-identical copy of vl-keykit's (`KeykitVectors`): the construction lives in the
server, not in a shared library.

### 5.10 The claim envelope of an opaque copy (#554)

Decision (product owner, 2026-12-10: "Yes, wrap it to the kit"): a recovery kit alone claims an orphaned opaque copy
over the link. A kit reaches the vault key only through KEV1 envelopes inside the copy, which the holder serves only
after a proof (§5.9), so the key owner also wraps the claim token itself to the vault's recovery recipients and leaves
those envelopes with the verifier. No new algorithm, suite or library: it is KEV1 (§5.2), suite 1, with a purpose and a
label of its own.

**What is wrapped, to whom.** The 32-byte claim token of §5.9 (of the current key version `v`, the one the verifier is
of), to each usable recovery recipient of the vault (customer class, not revoked: the grants §5.8 writes vault key
envelopes for, the pinned account key included where it is one), at most 16, one envelope each, sorted by recipient id.

**Format.** KEV1 byte for byte (§5.2's table), with:

| Field | Value |
| --- | --- |
| suite | `1` (X25519 + HKDF-SHA-256 + AES-256-GCM; recovery recipients are X25519) |
| purpose | `3` (registry: an opaque copy's claim token, 32 bytes) |
| recipient_class | `0` |
| key_version | `v`, the version the token is derived from |
| vault_uid | the vault's |
| recipient_id | SHA-256 of the recipient's X25519 public key |
| wrapped | `AES-256-GCM(K_wrap, nonce = 0^12, token (32), AAD = prefix)` |

```
K_wrap = HKDF-Expand(HKDF-Extract(salt = epk ‖ rpk, IKM = Z), "vh.kev1.claim" ‖ holder_fp ‖ prefix, 32)
```

`holder_fp` is §5.9's: the holder the token is bound to. It is in the authenticated context only, never in the bytes
(KEV1's layout is unchanged): an envelope made for one holder fails the wrap's authentication (`wrap_auth_failed`) when
opened with another holder's fingerprint. The claimant opens envelopes only with the fingerprint the holder it talks to
states, and only when it pinned that key for that holder (§5.9), so a holder can't hand out another holder's envelopes
as its own: they don't open (`opaque_claim_kit_mismatch`, before anything is presented).

150 bytes. The only differences from a vault key envelope are the purpose byte and the label (with the holder's
fingerprint after it), and all are inside what the wrap authenticates (the purpose in the AAD and the HKDF info, the
label and the fingerprint in the info): **neither can be taken for the other.** A vault key reader (vl-keykit's `kev1::unwrap`, every restore) refuses purpose 3 as `bad_purpose` and a
restore skips it (vectors `reserved_purpose_threshold_share` shows the same rule for purpose 2); the claim envelope's
reader refuses purpose 1 the same way, so a holder can't hand a vault key envelope to a claimant in the hope that its
payload (the key itself) comes back as a "token". A changed purpose byte fails the wrap's authentication; so does a
reader that ignored the purpose (the other label derives another `K_wrap`). Purpose 2 is left to the threshold share
the vectors already name. The label follows the pattern of the other formats built on the same construction (KAK1
`vhc.kak1.wrap`, vault labels `vh.vault-label.v1`, storage credentials `vhc-storage-credential-v1`). Reader checks, in
§5.2's order and names: `bad_magic`, `unsupported_version`, `unsupported_suite` (anything but 1), `bad_purpose`
(anything but 3), `unsupported_recipient_class`, `reserved_nonzero`, `recipient_mismatch`, `bad_length`, `bad_ephemeral`,
`wrap_auth_failed`, `bad_key_version`; the vault is not checked by the reader (a claimant does not know the copy's uid
before its claim is granted) but returned authenticated, and the claimant keeps only tokens of vaults its kit names
(when it names any). Implemented in the server (`mirror/opaque/ClaimEnvelope.hpp`), because vl-keykit writes and reads
purpose 1 only; the same code with purpose 1 and `vh.kev1.wrap` produces vl-keykit's vault key envelope byte for byte
and opens one (`OpaqueClaimEnvelope.TheWrapIsKev1sByteForByte`).

**Where it lives and travels.**

| Where | What |
| --- | --- |
| The key owner | nothing new: the envelopes are made again from the current key when sent; `opaque_link_publish.claim_recipients_sent` (migration 193) is SHA-256 over the sorted recipient ids last wrapped to |
| The link | `peer.opaque.verifier`'s optional `envelopes` (hex, 0 to 16), only to a host whose hello names `opaque_claim_kit`, with every verifier sent (§5.9: before the first generation, on a new current key version, on a new pinned key of the holder, on a reconcile) and also when the recipient set changes (one added, one revoked); bound to the same `holder_key_fingerprint` as the verifier |
| The holding server | `opaque_claim_envelope` (migration 193): the set last sent, replaced as a whole with each verifier (never merged), each checked by its prefix's structure before it is stored (purpose 3, suite 1, class 0, 150 bytes; it can't open them) |
| Before a proof | `peer.opaque.claim.envelopes {copy}` → `{envelopes}`: to a linked server allowed to see the orphan (§5.9, `peer.accept_vaults`), for an orphan only (the same not_found otherwise), nothing else in the answer; audited `opaque.claim.envelopes` with the copy, the linked server and the count. The orphan listing says only `kit_claimable` (a verifier and at least one envelope are held), never the envelopes |
| The claimant | opens the one addressed to its kit's seed (§5.3's X25519 key) with the holder's fingerprint (§5.9: stated in the orphan listing, pinned by the claimant for that holder), presents the token as §5.9's claim does; the token is cleansed after use and never logged, audited, reported or printed |

**What the holder and a viewer learn.** Nothing about the token or the key: an envelope is a public-key ciphertext to a
recipient the holder can't name (it sees `recipient_id`, a SHA-256 of a public key, as a bucket sees it on a vault key
envelope), with the vault uid and key version in clear in the prefix, as on every KEV1 envelope. A linked server
allowed to see the orphan obtains, before any proof, the same: the vault uid, the key version current when the link
ended, how many recipients the vault had and their recipient ids. It can't open them without a recipient's seed. Tokens
are as one-way as §5.9 says; an envelope adds no way to the token for anyone but a recipient, who could derive it from
the vault key it already unwraps from the copy's own envelopes anyway.

**Rotation and recipients.** The envelopes are of the token of the current version, so a key rotation (or a salvage's
fresh version) sends new ones with the new verifier, and the holder replaces the set: a retired version's envelope is
never kept. A recipient revoked is left out of the next set (sent at once, not at the next rotation), so the holder no
longer holds an envelope for it; as §5.7 says of vault key envelopes, an envelope it already received keeps opening,
which a rotation answers. A recipient enrolled after the copy's link ended is not covered: the holder takes no
instruction for a closed copy, and its envelopes are the ones the key owner sent last.

**A copy without an envelope** (published before migration 193, by a server without it, to a host without
`opaque_claim_kit`, or while the vault had no recovery recipient): listed with `kit_claimable` false; a kit alone is
refused `opaque_claim_key_missing`, saying a key export still works. A kit none of the envelopes is addressed to is
refused `opaque_claim_kit_mismatch` before anything is presented (no wrong attempt is charged; the holder released the
envelopes and nothing else).

**Vectors.** `vectors/` is a byte-identical copy of vl-keykit's (`KeykitVectors`) and its scheme writes purpose 1 only
(the vault key, `vh_crypto_vectors.py`'s `kev1` set); a purpose-3 vector there would mean editing that generator, which
two libraries carry verbatim, so none is added. The envelope's own vector lives with its test: the token of §5.9's
vector (`v = 3`, its `holder_fp`), recipient secret `11 × 32`, ephemeral secret `22 × 32` give recipient public key
`7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13` and envelope
`8956484b0d0a1a0a000100010300000000000003a0a1a2a3a4a5a6a7a8a9aaabacadaeafd19bf3f082782c87b783fe7134698aeff6e66d9f86afaf7cf9e9b8bf40bab3ff00200faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20af77676bb1ad43fc1f5b460a668f2f52b220b4c7f72403017d8791bf349f309731080f82b2cc6798d3aa7c9cd44570af`,
computed independently with Python's `cryptography` (X25519, AESGCM), `hmac` and `hashlib` (HKDF by hand; the same
code reproduced the earlier, unbound envelope first) and checked by
`OpaqueClaimEnvelope.TheEnvelopeMatchesTheIndependentVector`; `.AnEnvelopeMadeForAnotherHolderDoesNotOpen` checks the
binding.

## 6. Restore into a new instance

### 6.1 Command

`vh vault recover --bucket <name> --api-key <id> --kit <file | -> [--export <file>] [--into <new vault name>]
[--accept-rollback] [--dry-run]`, on a fresh install (or any instance), run by its operator. ws: a paired-device
command (key material never travels through browser sessions, D4).

### 6.2 Procedure

1. Read `.vaulthalla/layout.json` as a hint; list `.vaulthalla/key/`.
2. Derive the recipient key from the seed; unwrap every envelope addressed to it for the kit's `vault_uid`
   (`recipient_mismatch`, `bad_purpose` and `unsupported_recipient_class` envelopes are skipped, never fatal). Add versions from `--export` if given.
3. Open the root with the held versions; apply the chain rules with the kit's checkpoint of this bucket as `known` (§4.1,
   §4.5).
4. **Provenance (the key-import rule, carried to a new node).** A version becomes canonical in the new vault only if
   its `key_check` (recomputed from the bytes, with the *origin* vault id) matches the root's and its attestation
   verifies under an attestation key pinned in the kit, over the origin node id and origin vault id
   (`"vh-key-attest-v1" ‖ node_id ‖ UInt64BE(vault_id) ‖ UInt32BE(version) ‖ key_check`, `key-backup.md`). This is
   revision 3's rule with the trust anchor moved from the dead node's database to the customer's kit: keys are
   recovered, never introduced. A version without such proof is not made canonical: the restore stops and offers
   salvage (decrypt what authenticates, re-encrypt under a fresh key, `key-backup.md` "Salvage"), confirmed
   separately. Trust-anchor cases, each tested:

   | Anchor | Result |
   |---|---|
   | pinned key in the kit or export verifies the version's attestation | canonical |
   | no anchor supplied (no kit, or a kit/export without public keys) | salvage only |
   | anchor present but empty | salvage only |
   | anchor that doesn't verify (another node's key, a forged key, an attestation over another vault id, node id or version) | salvage only, and the report names the mismatch |
   | attestations re-signed by the **restoring** node | never accepted as proof of origin: the new node's key is not in the customer's material |
   | key check recomputed from the bytes differs from the root's or the attestation's | the version is refused (damaged or foreign key) |

5. Load segments, create a new vault (new numeric id, same `vault_uid`) bound to the bucket with
   `storage_layout = 'opaque_v1'`, rebuild `fs_entry`/`files`/trash/symlinks, `remote_object_index`,
   `upstream_object_version`, snapshot records (members marked restorable only where the bucket holds the
   generation), key rows (sealed under the new host's `vault_master`, provenance recorded: "recovered from node X
   vault Y, attestation verified with kit key N", then re-attested by the new node).
6. Reconcile with a listing of `o/` (§4.4): orphans to `/Recovered/`, missing objects marked.
7. Start the vault in cache strategy (nothing is downloaded until read), publish a new root (`epoch + 1`) so the old
   node, if it ever comes back, sees a fork and stops (§4.1). Amended 2026-11-12 (06 §5.5): it sees a fork only if
   it published past the state the restore read; otherwise it would merge the restored root as another writer's.
   As proposed in 06, the restored root lists only the new node in `writers` (§3.2), and the old node stops on that.
8. Report: files, folders, versions, snapshots (restorable / not), key versions recovered, orphans, missing objects,
   checkpoint comparison.

`--dry-run` does steps 1-6 into a scratch schema and reports without creating anything; the migration's
verification (spec 01 §6.3) is the same code.

### 6.4 As implemented (#371)

- **Plan** (`vault::recover`, `core/{include,src}/vault/Recover.*`; no database writes): the vault uid (the caller's,
  else the kit's, else the bucket's hint; a hint the kit doesn't list is `kit_vault_mismatch`), every KEV1 envelope
  (`kid` → recipient id and version; the kit's seed unwraps those addressed to it, `recovery_material_mismatch` when
  none is), the export's versions (`parseExport`; exports now carry `node_id` and `vault_uid`), `loadForRestore` with
  the kit's checkpoint of this bucket (`boundFor`, `loadBounded`: the table in §4.5), else a blind rebuild. Per version
  one key: the root's key check picks among candidates (planted keys lose), the export's first without a root.
  Reconciliation: one LIST of `o/`; objects no entry names are read by their 120-byte header and placed under
  `/Recovered/<uid>` (empty plaintext needs no key); an object whose ETag or size moved since the manifest is read by
  its header (generation and key version); entries without an object are restored and reported `missing_objects`;
  entries whose folder is gone (a lost segment) or that form a cycle go under `/Recovered`. `MeteredStore` counts
  manifest, envelope, header and content bytes (`downloads.content_bytes` stays 0).
- **D1** (`prove`): evidence per version from the root (its producer's node and vault id), the root's recorded
  `keys[].origin` (a version an earlier restore recovered) and the export; pins from the kit entry (keys, origin node
  and vault) and export public keys. Verdicts `verified`, `no_anchor`, `empty_anchor`, `unattested`, `unverified`,
  `wrong_node`, `wrong_vault`, `self_attested` (a pinned key that is any of the restoring node's own attestation keys)
  and `key_check_mismatch` (refused, not salvaged). `blocking()` = versions live files (or the current version) need
  that aren't canonical; any blocking version makes the restore `salvage_required`.
- **Write** (`db::query::vault::Recover::apply`, one transaction; migration 131 `vault_key_origin`): the vault (a
  reserved id, the bucket's uid, `opaque_v1`, cache strategy), the tree with the manifest's uids and inodes from the FS
  cache, trash, `remote_object_index` (source `manifest`), `upstream_object_version` (origin `observed`), snapshot
  records (members `upstream_state = sent` where the bucket holds their generation, else `none`), the canonical key
  versions (re-sealed, re-attested by this node, the verified evidence as their origin), grants of class customer with
  a public key (the root's `grants[].public_key`, added by #371, or the kit's own) and their envelope rows, the file
  recovery preference, and `remote_manifest_state`/`remote_manifest_root` at the loaded root. Salvage: a fresh key at
  `max(every version the bucket names) + 1` as current, canonical versions retired, a `vault_key_salvage` row naming
  the salvageable versions, then `ops::vault_keys::salvageRecoveredVault` runs the import's salvage pass; files under
  versions nothing holds are left out and reported. The supplied keys are never stored.
- **Surfaces** (`ops::vault_recover`): `vh vault recover --api-key --bucket [--kit] [--export] [--into] [--vault-uid]
  [--accept-rollback] [--dry-run] [--salvage --confirm-name]` (the kit and export are read by `vh` and sent as one
  bundle) and ws `vault.recover` (paired devices; `recover_requires_device` elsewhere; keys step-up bound to the
  bucket; excluded from MCP). Audit `vault.recover`. After the write the vault is reinstated and publishes epoch + 1.
  `--dry-run` plans in memory (no scratch schema): the same code without the write.
- **Also fixed here:** key rotation and salvage record the object they PUT in the remote index
  (`CloudEngine::recordOwnUpload`), so an `opaque_v1` manifest names the object the bucket holds after a rotation;
  `vh vault keys status` reports each recovered version's `origin`.
- **Tests:** `VaultRecoverTrustAnchor.*` (every row of the step 4 table), `VaultRecoverDb.*` (fresh node from the kit,
  second restore through the recorded origin, dry run, salvage, export-only after a rotation, rollback, wrong
  material, deleted root versioned and unversioned, corrupt segment). The drill (§7): `vhh drill recover` (fake S3
  with versioning, three private instances with their own databases and swtpm) and `tools/harness/drill_recover_r2.sh`.

### 6.5 Amendment (2026-11-17): a Mac as a key version's origin

Vaulthalla Desktop keeps Desktop-held vaults (formerly "Desktop-only vaults") with no server (vaulthalla-desktop
`docs/desktop-vaults.md`). Until now a Mac attested nothing, so a server taking such a vault over (`vh vault recover
--from-cloud`) found every version `unattested` and could only salvage. Decision (maintainer, 2026-11-17): **a Mac signs for the key versions it creates
the way a server does**, and the server proves a Mac-origin version exactly as it proves a server-origin one.

**What a restore proves for a version today (unchanged).** With the bytes K of version v and a per-version origin
(node id N, that node's vault id I: vaulthalla-cloud#31, vaulthalla-server#452):

- the key check `kc = BLAKE2b-128(key = K, "vh-key-check-v1" ‖ ASCII-decimal(I) ‖ UInt32BE(v))` recomputed from K
  equals every recorded check (the bucket's root, the export, the cloud's records); a mismatch refuses the version;
- an Ed25519 signature over `"vh-key-attest-v1" ‖ N ‖ UInt64BE(I) ‖ UInt32BE(v) ‖ kc` verifies under an attestation
  key the customer's material pins: a kit's `attestation_public_keys`, or, from the cloud, the version's recorded
  `attestation.public_key`; the restoring node's own keys never count (`self_attested`).

**The same proof for a Mac (no second format).**

| Field | Server | Mac |
| --- | --- | --- |
| N, node id | `device_node.node_id`, a UUID string (36 characters, hyphens) | the Mac's Vaulthalla Cloud installation id: 26 lower-case Crockford base32 symbols, no hyphen. The two forms can't be equal, so no Mac origin is ever a server's. |
| I, vault id | the vault's local serial (1 to 2^31 - 1) | **derived from the vault uid**: `1 + (UInt32BE(uid[0..3]) mod (2^31 - 1))`, the same range. A Desktop-held vault has no local number; this one is a function of the vault itself (anyone holding the uid recomputes it, nothing new is stored), and it fits every existing field (the key check's decimal, the attestation's UInt64BE, the server's 32-bit vault ids). Two of a Mac's vaults may share an I (chance 2^-31); that proves nothing about either, because kc is keyed by each vault's own key. |
| signing key | Ed25519 from a TPM-sealed 32-byte seed (`KeyProvider "key_attest"`), id `key_attestation_keys.id` | Ed25519 from a 32-byte seed in the Mac's **app-only** keychain group (`<TEAM>.sh.vaulthalla.app.account`), this device only, never the group the Finder extension shares; the Secure Enclave can't hold it (it signs only P-256, and the format is Ed25519). Id: `1 + (UInt32BE(SHA-256(public key)[0..3]) mod (2^31 - 1))`, so it needs no counter; every attestation carries its public key. |

A vault placed on another Mac (or adopted from a server) keeps every recorded origin: the versions the first Mac made
stay proven by its attestations (the cloud never replaces a recorded version's origin), and the new holder attests
only the versions it creates, under its own N and I. A Mac never attests a version it didn't create.

**One implementation.** The key check, the attestation message, signing and verifying, and the Mac's I move to
vl-keykit 0.5.0 (`vl/keykit/attestation.hpp`, and its C API for Desktop), with vectors in `vectors/vectors.json`
`key_provenance` (generated here, copied there). vl-keykit, not vl-vaultfmt: it already owns the formats beside these
(the recovery kit that pins `attestation_public_keys` and names the origin node and vault, KEV1, the account key's
Ed25519 statements), and vl-vaultfmt depends on it. `vault/KeyCheck.cpp` and `vault/KeyAttestation.cpp` keep their API
and call it; nothing here re-implements them.

**Nothing weakens.** The restore rule (§6.2 step 4, `VaultRecoverTrustAnchor.*`) is not touched: a Mac-origin version
without an attestation, or with one that doesn't verify over its N, I, v and kc under a pinned key, is still unproven
and the restore still stops with `salvage_required`.

### 6.3 Opaque copies

A vault with an opaque copy on a linked server (spec 04) can also be restored by this procedure from the copy, over the
link or from its dump: the copy's chosen generation stands in for the bucket's root, its segments and envelopes for the
bucket's, and the planner, D1 proofs and salvage rule run unchanged (`.claude/context/opaque-mirror.md`, "Recovery").

## 7. Catastrophic restore drill

Automated in the harness (fake S3 with versioning) and run live once per release candidate on R2 and, when the test
identity allows versioning, AWS (one `vh-test-*` bucket per run, deleted afterwards).

**Setup:** an `opaque_v1` vault with 2,000 files in nested folders (0-byte, small, multipart-sized), symlinks,
renames of files and folders, files in the trash and purged files, two key rotations (one with the retired version
still referenced by provider versions), provider versioning with retained history (AWS), a snapshot, an aborted
multipart upload, a recovery recipient enrolled after the first rotation, a key export taken before the second
rotation, and a checkpoint.

**Destroy:** stop the daemon; drop the database; wipe the TPM state (`swtpm` state directory) or the Secure Enclave
keys; delete the host's backing store.

**Restore:** fresh install, new TPM; `vh vault recover --kit kit.json`.

**Pass criteria:** the plaintext tree (path, bytes, mode, mtime, symlink targets) equals the pre-destroy tree; trash
equals; every provider version is listed with the right key version and restores; snapshot members are restorable
exactly where the bucket holds their generation and labelled otherwise; key status shows every version present and
attested-by-origin; the vault rotates its key and syncs afterwards; a second `recover` of the same bucket into
another instance is consistent; zero bytes downloaded beyond headers, manifest and envelopes until a file is read.

**Negative drills:** root deleted (versioned → older root; unversioned → blind rebuild; content intact under
`/Recovered`); one segment corrupted; root rolled back with a newer checkpoint (refused; accepted with
`--accept-rollback`); wrong seed; a kit for another vault; an export only (no seed) after a rotation (versions after
the export are reported missing, never invented); envelopes present but the kit lacks attestation keys (salvage
offered, nothing canonical); a kit whose attestation key belongs to another node, and one with an empty key list
(salvage only); restored attestations re-signed by the restoring node presented as an anchor (refused).

**Independent host:** the restore runs on a different machine from the one that wrote the vault (harness: a second
private instance with its own database and swtpm state; live: written on dev, restored on a separate VM or Mac), with
nothing shared but the bucket and the customer material.

## 8. Test plan

| Test | Proves |
|---|---|
| `ManifestVectors` (C++), Desktop equivalent | the manifest objects, chain rules and KEV1 envelopes in `vectors.json` |
| `ManifestPublish*` (fake S3) | CoW order (segments then root), `If-Match` conflict → merge, GC keeps the last three roots' segments, cadence |
| `ManifestChain*` | rollback, fork, gap, missing/mismatched segments, older-root fallback |
| `ManifestContent*` | every DB fact the restore needs is in the manifest (round trip DB → manifest → scratch schema → compare) |
| `RecoveryRecipient*` | enrollment requires a paired device + step-up; envelopes written for every existing and future version; removal stops new envelopes (old ones stay: they can't be unpublished from the customer's copies anyway) |
| `VaultRecover*` | §6.2 steps incl. the provenance rule; dry run writes nothing |
| `VaultRecoverTrustAnchor*` | every row of the §6.2 step 4 table: verified, missing, empty, wrong-node, wrong-vault, self-attested and key-check mismatch anchors |
| `RecoveryRequirement*` | managed-storage creation and writes refused without a recipient (amended 2026-11-12: the attach to a managed bucket and its uploads, §5.5); last-recipient removal refused; BYOS without a recipient or a verified, current export reports `recovery_material_missing`; a rotation makes an export stale |
| `Kev1ReservedFields` | envelopes of a reserved purpose or recipient class are rejected by the reader and skipped by a restore that still succeeds from the customer's envelopes |
| `RecoveryNoSilentCustody` | creating an account-free vault, upgrading, adding managed storage or enrolling a recipient never adds a non-customer grant or sends key material anywhere but the bucket (request capture). **Amended 2026-11-12:** two exceptions, both envelopes only (never a vault key, seed, kit or export) and both to the linked account's cloud recovery: a vault a person enrolled (`vh cloud recovery enroll`, spec 05 §3.2), and a managed vault, whose only automatic grant is the account key a person pinned. An account-free, BYOS or local vault makes no cloud request and gets no grant it wasn't given |
| `KeysImportFromKit*` | `MasterSecretLost` on the same host, then import from the kit's envelopes restores the vault under the existing attestation rules |
| `ManifestReplay*` | an older complete state (root + segments + object versions) authenticates; without a checkpoint the report says "freshness unverified"; with one, older states are refused |
| `ManifestVersionLog*`, `ManifestProbe*`; `ManifestPublish*` and `ManifestChain*` in both modes (amended 2026-11-12, as proposed in 06 §8) | the `version_log` path: every interleaving of two writers and a reader, crashes at every step, listing lag and order faults detected, the probe's every result, `writers` |
| Drill (§7) | the north star, end to end |

## 9. Proposed implementation issues

- **WS3-a. Manifest v2.** Root/segment documents, CoW publish with conditional PUT, GC, chain rules,
  `remote_manifest_state` epoch, replaces `index-v1.json` for `opaque_v1` vaults. Depends on WS2-a, WS1-a.
- **WS3-b. Recovery recipients and KEV1.** Enrollment (CLI or a paired device, D4; #325's step-up once it lands), envelope writer, root key
  history with attestations, attestation public keys in exports, the D2 requirement rules (§5.5),
  `vh vault keys import --recovery-kit` (§5.6), `vh-recovery kit create` offline tool, kit format. Depends on WS3-a.
- **WS3-c. `vh vault recover` + drill.** Restore procedure with the D1 trust-anchor rules, dry run, harness drill on
  an independent instance, live R2 drill script. Passing it lifts the internal staging of `opaque_v1` creation.
  Depends on WS3-a, WS3-b.
- **Desktop: recovery kit and checkpoints** (in `vaulthalla-desktop`): generate the seed, enroll the recipient,
  store the kit and checkpoints in the 1Password item, refresh attestation keys. Depends on WS3-b.
