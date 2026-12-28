---
title: Device Approvals
navTitle: Device Approvals
description: How a paired device such as Vaulthalla Desktop gets a person's approval for a sensitive action - the approval key, its signed single-use challenges and canonical payload, and approvals made with a passkey in the web console.
order: 725
status: published
tags:
  - reference
  - protocol
  - security
  - desktop
---

# Device Approvals

A paired device's mutual-TLS key proves **which device** is connecting. It never proves that a person is there. A
routine connection, a device reporting that the operating system checked a fingerprint, or any flag a client sets
never counts as a person's approval. Routine traffic (sync, the file provider, transfers, reads, key backup inside the
device's [key-backup grant](#key-backup-grants)) never asks for one.

A few actions need a fresh approval by a person: the step-up families (their contract entries carry `step_up`,
see [WebSocket Protocol](/reference/ws-protocol)). There are four exceptions on a paired device, all only for a
full-access device connected directly (not scoped, not through the relay), which is trusted for them by its device key,
so only the account's permissions decide, with no approval:

- the `secrets` family (S3 gateway keys, provider credentials), with no recovery cooldown either;
- three [opaque copy](/mirroring/opaque-copies) actions, by name, not their families: offering a vault
  (`mirror.opaque.offer`), ending a copy with its removal (`mirror.opaque.end` with `remove_copy`) and removing a copy
  held here (`mirror.opaque.remove`). The recovery cooldown still holds the offer back. Every other `keys` and
  `data.destroy` action (a keyed mirror, deleting a vault, key export, recovery) still needs an approval;
- the server's email settings (`email.config.update`), also by name, for an account that may change settings. The
  recovery cooldown holds them back. A new `email.resend.endpoint` still needs an approval, because the stored API key is
  sent there, and so does every other setting, including the same email settings through `settings.update`. A client finds
  this behind the capability `email.settings.device`;
- the answers of the [setup guide](/getting-started/web-console#setup-guide) (`setup.guide.answer`,
  `setup.guide.recommended`), for an account that may change settings: the idle sign-out, who may open links, the space
  for previews, a second step for more people, and more time for deleted vaults and for the history. The recovery cooldown
  holds them back. Less time for deleted vaults or the history, a second step for fewer people, any change to passkeys or
  to how long the trash keeps files, and letting Desktop connect from other computers still need an approval. The same
  settings through `settings.update` do too. [Changing a setting step by step](/getting-started/web-console#change-something-step-by-step)
  (`settings.change.save`, `settings.change.undo`) saves the guide's settings by the same rules. A scoped device can use
  neither. Capabilities `setup.guide` and `settings.change`.

Each such operation is audited as `auth.stepup.grant` with `method: device_session`. For anything else a command on a
paired device's session answers `step_up_required` with `methods` saying how this device can get it approved:

::docs-table[Approval methods]{kind="generic"}
| Method | What it is | Families |
| --- | --- | --- |
| `device_approval` | A signature by the device's **approval key** over a server challenge | `keys`, `device.trust` (the key-backup grant commands are `device.trust`), `identity` |
| `console_approval` | A person approves the device's request in the web console **with a passkey** | any family |

Either way the approval becomes a grant on **the device session that asked**, never on another session, for the
family and (for `keys`, `device.trust` and `data.destroy`) the exact target the refusal named. A target-bound grant is
spent by one use; every grant ends after `auth.mfa.step_up_ttl_seconds` (300 by default) or with the session. The
device then sends the refused request again.

The `identity` family is different: it answers a protected vault's identity check
([Multi-Factor Sign-In](/admin/mfa#identity-checks-on-vaults)). The approval leaves no grant; it marks the device's
whole sign-in identity verified (every protected vault, every session and HTTP lane of the device) until it goes unused
for `auth.identity_check.idle_seconds` or Desktop calls `auth.identity.lock`. Its challenge takes no target. Five wrong
answers within 15 minutes pause identity checks for 15 minutes (`identity_check_paused`); nothing is signed out.

:::toc[On this page]{depth="2" theme="compact"}
:::

## The approval key

A second P-256 key per device, separate from the mTLS key (which must work unattended). Vaulthalla Desktop keeps it
in the Secure Enclave with an access control that needs Touch ID or the Mac password for every signature. The server
stores the public key only (`device_approval_keys`, one per device).

It is registered in one of two ways:

- **With the pairing request:** `device.pair.request` carries `approval_key`, the key's SubjectPublicKeyInfo (91 bytes
  of DER: id-ecPublicKey, prime256v1, an uncompressed point) in standard base64. The request shows
  `approval_key_present`, and approving the pairing registers the key with the device.
- **Later, once, for a device paired without one:** `device.approval.key.register {public_key_spki_b64}`. A
  full-access device connected directly registers its own first key with no approval: it is already trusted by its
  paired device key. The key is recorded as registered by the device (registered_via `device_self`) and audited
  (`device.approval.key.register` with `via: device_self`, and `auth.stepup.grant` with `method: device_session`).
  It waits for the end of a recovery cooldown (`recovery_cooldown`) like any `device.trust` action. A scoped device
  or one connected through the relay can't register a key (`device_scope`, `relay_read_only`).

An approval key is never the device's mTLS key and never a key this node already knows (or knew: a revoked or
replaced key stays known for good). Revoking the device revokes its approval key.

### Replacing the approval key

A device moves to a new approval key, for instance when Vaulthalla Desktop creates one that also allows the Apple
Watch, with a signature from its **current** key. Nothing else authorizes it: not a console approval, not a step-up.

1. `device.approval.key.replace {public_key_spki_b64}` with the new key alone answers `{replaced: false,
   challenge_id, challenge, payload_b64, family, target, expires_at}`: a challenge under the same rules and limits as
   `device.approval.challenge` (single use, 120 seconds, this session, at most 4 open per session). The payload is the
   [canonical one](#challenge-and-signature) with `family` `approval_key.replace` and `target`
   `device.approval.key.replace:<device row>:<current key SPKI SHA-256>:<new key SPKI SHA-256>`, so it names exactly
   this device, its current key and the new key.
2. The device checks the payload, asks for the person's presence and signs it with the **current** key.
3. `device.approval.key.replace {public_key_spki_b64, challenge_id, signature_b64}` with the same new key answers
   `{replaced: true, key}` (the new key's SPKI SHA-256).

The new key is then the device's approval key (registered_via `replacement`, registered now). The old key is retired:
it never approves anything again and can never be registered again, on this device or another. A bad signature or a
challenge for another replacement is `invalid`, an expired, used or another session's challenge `not_found`, a key
this node knows `conflict`, a device without a key `approval_key_unavailable` (it registers one instead). Only a
full-access device connected directly replaces its key: never a scoped device (`device_scope`) or one paired or
connected through the relay. A replaced key counts as registered at its replacement for the
[recovery exception](#key-backup-grants).

The server can't verify that the key really asks for Touch ID: macOS gives it no attestation of that. The key is
trusted because it came with an approved pairing or from the paired device itself, it can't be exported, and every
signature is bound to one action. That is weaker than a passkey's user-verification flag, so an approval key approves only `keys`
and `device.trust` (decision D6).

## Challenge and signature

1. `device.approval.challenge {family, target}` (`family` is `keys` or `device.trust`; `target` is the refusal's)
   answers `{challenge_id, challenge, payload_b64, family, target, expires_at}`. The challenge is 32 random bytes,
   single use, valid 120 seconds and bound to this device session, the family and the target. Families the key
   can't approve answer `console_approval_required`; a device without a live key `approval_key_unavailable`.
2. The device checks the payload against what it knows, asks for Touch ID, and signs it with ECDSA P-256 over SHA-256.
3. `device.approval.submit {challenge_id, signature_b64}` (the DER signature, standard base64). The challenge is spent
   whatever the answer; on success the grant is on the session.

The payload, byte for byte:

```text
"vh-device-approval-v1" 0x00
node_id 0x00
server_spki_sha256[32]
approving_device_spki_sha256[32]
challenge[32]
family 0x00
target 0x00
UInt64BE(expires_at)
```

::docs-table[Payload fields]{kind="generic"}
| Field | Value |
| --- | --- |
| `node_id` | The node id `device.pair.status` and `device.endpoints` report |
| `server_spki_sha256` | SHA-256 of the SubjectPublicKeyInfo of the certificate the device listener presents (the pin) |
| `approving_device_spki_sha256` | SHA-256 of the approving device's own mTLS key SPKI (its device id) |
| `challenge` | The 32 challenge bytes |
| `family`, `target` | As in the challenge: no NUL bytes |
| `expires_at` | Unix seconds, 64-bit big-endian |

The server verifies against the payload as it computes it at submit time: a signature over another node, server key,
device, family, target, challenge or expiry never verifies, and neither does one by another key or a revoked one.

The shared test vector, with negatives that change one field each, is
`core/test-assets/device/approval-vectors.json` in the server repository (test keys only). Clients assert the same
bytes; `tools/dev/device_approval_vectors.py --check` verifies the file.

## Console approvals

For a device without an approval key, or a family the key can't approve:

1. The device sends `device.approval.request {family, target, summary}` on its own session and gets
   `{approval_id, state: "pending", expires_at, ...}`. A request lives 5 minutes. A device may have at most 3 open and
   make 10 an hour (`rate_limited`).
2. The account's signed-in console sessions receive `{"command": "auth.approval.pending", "data": {approval_id, device:
   {id, name}, family, target, summary, expires_at}}`; `auth.approval.list` lists the open requests.
3. A person approves with a **passkey**: `auth.approval.approve {approval_id}` returns the WebAuthn request options (a
   challenge bound to that console session and this request), and `auth.approval.approve {approval_id, credential}`
   verifies an assertion with user verification. Nothing else approves: a TOTP code or a password is refused, and an
   account without a passkey gets `passkey_required` (it does the action in the console instead). Or the person
   declines with `auth.approval.deny`.
4. The device polls `device.approval.status {approval_id}` on the same session (every 2 seconds). Once approved, the
   first answer leaves the grant on that session.

A device can't answer its own request or any other: the `auth.approval.*` commands are refused on device sessions.

## Approving a new device from a paired one

`device.pairing.approve` needs `device.trust` with the target `device.pairing.approve:<request>:<new key>:<code
digest>`. On an already-paired Desktop: open the window (`device.pairing.open`), read the request with
`device.pairing.pending`, let the person pick the code the new device shows, send `device.pairing.approve` (it answers
`step_up_required` with the target), approve it with the approval key, and send `device.pairing.approve` again. From
the web console the same approval is a passkey or password plus TOTP step-up, and `vh device pair` on the node needs
none.

### Into another account

A super admin may pair a new device into **another account**. No admin permission governs other people's devices
(listing and revoking every user's device is the super admin's too), so nobody else may. It is a person's decision:
never an agent, a scoped device or a device connected through the relay (`device_scope`); the console, `vh` on the
node and a full-access device connected directly may. `device.pairing.open` and `device.pairing.pending` answer
`may_pair_for_others`, so Desktop knows beforehand whether to offer it.

1. `device.pairing.open {user_id}` opens the window for that account (one that can sign in). The window says
   `owner_id` (the account), `owner_name` and `opened_by` (the super admin). Only whoever opened it sees and answers its
   requests; each pending request carries `owner_id` too.
2. `device.pairing.approve {request_id, code, user_id}` must name the same account (any other, or none, is
   `invalid`). The `device.trust` step-up works as for one's own device, with `:user:<id>` at the end of the target.
3. The new device belongs to that account and acts with that account's permissions, never the approver's.

Both are audited with the super admin as the actor and the account in the details (`device.pairing.open`,
`device.pairing.approve`: `user_id`, `user`).

## Key-backup grants

Vaulthalla Desktop backs up the keys of your vaults to 1Password in the background. A **key-backup grant** is what lets
one paired device do that without asking you each time: it is bound to that device and your account, and it names its
vaults one by one. A key export from the device for a vault its grant names needs no approval, on every reconnect and
after every key rotation. Any other export (another vault, an export of all vaults, a suspended grant) needs your
approval for that one export: `step_up_required` with family `keys` and target `vault.keys.export:<vault id>`.

::docs-table[Key-backup grant commands]{kind="generic"}
| Command | What it does | Approval |
| --- | --- | --- |
| `device.backup.grant.list` | Your grants (on a device's own session, that device's only) | none |
| `device.backup.grant.create {vault_ids, device_id?}` | Turns backup on for a device (on a console session, name it with `device_id`) | `device.trust`, target `device.backup.grant.create:<device row>:<vault ids>` |
| `device.backup.grant.extend {grant_id, vault_ids}` | Adds vaults (a new vault) | `device.trust`, target `device.backup.grant.extend:<grant>:<vault ids>` |
| `device.backup.grant.confirm {grant_id}` | Confirms a migrated grant, or resumes a suspended one | `device.trust`, target `device.backup.grant.confirm:<grant>` |
| `device.backup.grant.revoke {grant_id}` | Turns backup off for the device | none |

Vault ids in a target are ascending and comma-separated; a list longer than the target limit is named by
`sha256:` and the first 32 hex digits of that list's SHA-256. You need the export encryption keys permission (or super
admin), and every vault must be one you may export. One live grant per device: extend it rather than creating another.

- **The cap.** More than 60 vault key exports in an hour under one grant suspends it, and you get a notice. Exports
  then need your approval until you confirm the grant again. A Mac exporting every key in a burst is what a thief does.
- **Automatic revocation.** A grant ends when its device is revoked, your account is deactivated or deleted or loses
  the export permission, your MFA is reset, you sign in with a recovery code, or the device hasn't connected for 90
  days. You can turn it off any time in **Devices › My devices** (the Key backup column) or from Desktop.
- **After a recovery-code sign-in**, while the recovery cooldown runs, the same device may re-create its grant with its
  approval key, only if that key was registered before the recovery, and only for vaults the revoked grant named. A
  passkey added during the recovery, a console approval or another device can't.
- **Upgrading.** Devices paired before key-backup grants existed keep backing up: each got a `migrated` grant over
  exactly the vaults its user could export at that moment. The console asks you to confirm or turn it off; nothing is
  interrupted meanwhile, and a vault created later is added only by `extend`.

Every grant change is in the audit trail (`keys.backup.grant.create`, `.extend`, `.confirm`, `.migrate`, `.suspend`,
`.revoke` with its reason), and so is every export under a grant (`keys.backup.export`, with the grant and the key
versions).

## Audit

Every submission and console decision is in the audit trail (`vh audit list`):

- `device.approval.submit` (success, failure, denied);
- `auth.approval.request`;
- `auth.approval.approve` (success, failure, denied);
- `auth.approval.deny`;
- `device.approval.key.register` and `device.approval.key.replace` (success, failure, denied; the old and new key's first 16 hex digits).

Details carry the family, target, request id and device row, never signatures, assertions or codes.

:::related
- [WebSocket Protocol](/reference/ws-protocol) Versions, capabilities and error codes.
- [Paired Devices](/admin/devices) Pairing, device management and key-backup grants for operators.
- [Multi-Factor Sign-In](/admin/mfa) Passkeys and step-up in the web console.
- [Audit Trail](/admin/audit-trail) Reading the events listed above.
:::
