# Lockbox: one-time sealed credential requests

An operator sends an outside person (a client) a one-time link. The page behind it asks for named
credentials. The client's browser seals what they type to a public key the operator created, the link
closes, and the node holds the sealed result in memory until the operator collects it. The node can
never read it.

Lockbox is a sibling of link sharing and reuses its token, rate-limit, public-websocket and contract
machinery. It is not tied to a vault.

## Vocabulary

| Term | Meaning |
| --- | --- |
| lockbox | One request: a template, a one-time link and, once filled, a sealed payload. |
| template | What the client is asked: title, who is asking, message, named fields, options. |
| opener | Whoever holds the lockbox private key: a paired Desktop (`device`) or the web console (`console`). |
| seal | What the client's browser does on submit. |
| collect | The opener fetches the sealed payload and decrypts it locally. |
| purge | The owner confirms collection (or discards); the node wipes its copy. |

States: `open` → `sealed` → `collected`. Side exits: `revoked`, `expired`, `lost`.

## Security properties

1. **The node is blind.** It stores a template, a token hash and an opaque envelope. It never holds a
   key that opens the envelope. Postgres, backups, logs and nginx never see credential values.
2. **The recipient key travels in the link, not from the server.** The link is
   `/lockbox#<token>.<recipient public key>`. Nothing after `#` reaches the server. The page seals to
   the key in the fragment, so the node cannot substitute a key without serving altered code.
3. **The envelope is bound to the request.** Its authenticated header carries the lockbox id and the
   SHA-256 of the exact template bytes. The opener rejects an envelope whose template hash differs
   from the template it created, which detects a node that changed what the client was asked.
4. **One time.** `open → sealed` is a single atomic transition. A second submit is refused.
5. **Sealed payloads live in memory only**, in locked, zeroed buffers, until purge, revoke or the
   retention limit. A daemon restart loses them: the lockbox becomes `lost` and is re-issued.
6. **Lengths are hidden.** The plaintext is padded to a fixed bucket before sealing.
7. **Agents never touch it.** The whole `lockbox.*` family is excluded from every MCP surface.

Stated limit: a node that is compromised while the client loads the page can serve code that leaks
what they type. The console opener adds the same exposure at open time; the Desktop opener does not,
which is why Desktop is preferred when the operator has one.

## Envelope `LBX1`

All integers big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `LBX1` |
| 4 | 1 | version = 1 |
| 5 | 1 | suite = 1 (ECDH P-256, HKDF-SHA-256, AES-256-GCM) |
| 6 | 2 | reserved = 0 |
| 8 | 16 | lockbox id (UUID bytes, network order) |
| 24 | 32 | SHA-256 of the template's UTF-8 bytes, exactly as stored |
| 56 | 65 | ephemeral public key, uncompressed SEC1 |
| 121 | n + 16 | AES-256-GCM ciphertext and tag |

- `Z` = ECDH(ephemeral private, recipient public), the 32-byte x coordinate.
- key = HKDF-SHA-256(ikm = `Z`, salt = SHA-256(ephemeral public ‖ recipient public), info =
  `vh/lockbox/seal/v1`, 32 bytes). Both public keys are the 65-byte uncompressed form.
- nonce = 12 zero bytes (the key is used once). AAD = bytes 0..120 of the envelope.
- plaintext = 4-byte length `L` ‖ `L` bytes of UTF-8 JSON ‖ zero padding, total size `n` one of
  1024, 4096, 16384, 65536. The smallest bucket that fits is used.

Payload JSON: `{"v":1,"fields":{"<field id>":"<value>"},"extra":[{"label":"…","value":"…"}],"note":"…"}`.
`extra` (at most 16) is present only when the template allows it; `note` only when allowed. A field
the client left empty is omitted, as are an empty `extra` and `note`.

The node validates structure only: total length, magic, version, suite, reserved, lockbox id, template
hash, that the ephemeral key starts with `0x04`, and that `n` is a bucket size. It never decrypts.

Test vectors: `design/core/lockbox-vectors.json`, shared by the web, core and Desktop tests.

## Template

Authored by the creator, stored and served verbatim as a UTF-8 string of at most 16 KiB. The hash in
the envelope is over those exact bytes, so there is no canonical form to disagree about.

```json
{"v":1,"title":"…","from":"…","message":"…",
 "fields":[{"id":"f1","label":"…","kind":"password","hint":"…","required":true}],
 "allow_extra":false,"allow_note":true}
```

The node parses it only to enforce limits: `title` 1–120 chars, `from` ≤ 120, `message` ≤ 2000,
1–32 fields, `id` matching `^[a-z0-9_]{1,32}$` and unique, `label` 1–80, `hint` ≤ 200, `kind` one of
`password`, `username`, `text`, `url`, `note`, `secret`. Unknown keys are refused. `title` is also
copied to a column for listings.

## Link and token

Token `vhl_<uuid>_<secret>` (a hyphenated UUID and 32 random bytes as 52 lowercase Crockford base32
characters), generated and hashed exactly like share tokens (`share::Token`), under its own domain
`vh/lockbox-token/v1`. The plaintext token is returned once, by `lockbox.create`.
The creator builds the link: `<origin>/lockbox#<token>.<base64url of the 65-byte recipient key>`.

## Openers

| Kind | Private key lives | Who may collect |
| --- | --- | --- |
| `device` | In the creating Desktop's Secure Enclave. | Only a device session of that device, as the owner. |
| `console` | Wrapped in the browser by the owner's passkey (WebAuthn PRF) or a passphrase (PBKDF2-SHA-256); the node stores the wrapped blob `opener_wrap` (opaque string, ≤ 4 KiB). | Only a signed-in console session of the owner. |

Console wrap (`opener_wrap`, a JSON string the node never interprets). The browser generates the P-256 key
pair, exports the private key as PKCS#8 and encrypts it with AES-256-GCM under a wrapping key. The wrap
carries `key_sha256` (SHA-256 of the 65-byte recipient key) and `template_sha256`, and the AAD is
`key_sha256 ‖ template_sha256`. The recipient key itself is never in the wrap: the node must not learn
the key a lockbox is sealed to, or it could seal a forged answer to it. The opener derives the public
key from the unwrapped private key and checks it against `key_sha256`. Opening compares the envelope
against the template hash the creator authenticated, not against whatever template the node serves
later. Two kinds:

- `{"v":1,"kind":"passkey-prf","key_sha256":…,"template_sha256":…,"salt":…,"iv":…,"wrapped":…}`: the
  passkey's WebAuthn PRF output for `salt` (32 random bytes), through HKDF-SHA-256 (empty salt, info
  `vh/lockbox/wrap/v1`). Needs user verification. Credentials are discoverable and the assertion is
  used only for its PRF output; it is never sent to the node.
- `{"v":1,"kind":"passphrase","kdf":"pbkdf2-sha256","iterations":600000,"key_sha256":…,
  "template_sha256":…,"salt":…,"iv":…,"wrapped":…}`: for passkeys without PRF and accounts without a
  passkey. NFC-normalised, at least 12 characters; the console offers a generated one. A node that
  keeps the wrap can guess passphrases offline, so this is the weaker form.

Binary values are unpadded base64url.

The node records `opener_kind`, `opener_device_id` (the paired device's row id, so rotating the
device's certificate does not strand a lockbox), `opener_wrap` (console; printable ASCII) and
`opener_key_sha256` (SHA-256 of the 65-byte recipient key). Whoever creates a lockbox is its opener.

## Lifecycle on the node

- **Persisted (Postgres, table `lockbox`):** id, owner user, title, template, template hash, token
  lookup id and hash, opener columns, state, `created_at`, `expires_at`, `sealed_at`,
  `sealed_until`, `closed_at`, and the submitter's address and user agent at seal time.
- **Memory only (`lockbox::SealedStore`):** the envelope, in `SecretBytes`, keyed by lockbox id.
  Modelled on `device::Pairing`: a mutex, lazy expiry on every call, no persistence.
- `open` past `expires_at` is `expired`. `sealed` past `sealed_until` is wiped and `expired`.
- At daemon start every `sealed` row becomes `lost`.
- Submit: put the envelope in the store, then `UPDATE … SET state='sealed' WHERE state='open' AND
  expires_at > now()`. If no row changed, drop the envelope and refuse.

## Commands

Public, on a `/ws/lockbox` handshake (its own pending session mode; these are the only commands it
may run, and no other session may run them):

| Command | Payload | Result |
| --- | --- | --- |
| `lockbox.public.open` | `token` | `lockbox_id`, `template`, `state`, `expires_at`. A valid token for a closed lockbox returns its state without the template; an unknown token is `not_found`. |
| `lockbox.public.submit` | `token`, `envelope` (standard base64) | `sealed_at`. Refused with `lockbox_closed` when the lockbox is not open, not-found for an unknown token, `lockbox_envelope_invalid` for a malformed envelope, `lockbox_disabled` when the feature is off. |

Management (signed-in console or device session; never share, never MCP):

| Command | Notes |
| --- | --- |
| `lockbox.create` | `template`, `opener {kind, key_sha256, wrap?}`, `expires_in_seconds` → `lockbox`, `public_token`, `public_url_path` (`/lockbox#<token>`). A device session may only create `device`; a console session only `console`. |
| `lockbox.list` | Own lockboxes; `scope: "all"` needs `manage_all`. Metadata only. |
| `lockbox.get` | One lockbox, with `template`; `opener_wrap` only for the owner. `manage_all` may read another user's template, never its wrap. |
| `lockbox.collect` | Owner and matching opener only. Returns `envelope`. Does not wipe. |
| `lockbox.purge` | `sealed → collected`; wipes. |
| `lockbox.revoke` | `open` or `sealed` → `revoked`; wipes. |
| `lockbox.delete` | Removes a row in a terminal state. |

Push: `lockbox.changed {lockbox_id, state}` to every signed-in session of the owner, device sessions
included.

Rate limits (per client address and token lookup id): `lockbox.public.open` 20 per 5 minutes,
`lockbox.public.submit` 6 per 15 minutes.

Capability `lockbox.v1` (append-only list). Clients show the feature only when it is present.

## Permissions and settings

`admin::LockboxPermissions`, modelled on `admin::MirrorPermissions`: `use` (create and manage your
own) and `manage_all` (list, revoke and delete anyone's; never collect). Super admins hold both.

Config `lockbox.*`: `enabled` (true), `default_expiry_days` (7), `max_expiry_days` (30, range 1–365),
`sealed_retention_days` (7, range 1–90), `max_active_per_user` (100, range 1–10000). Turning `enabled`
off refuses `lockbox.create` and both public commands; owners can still collect, purge, revoke and
delete what already exists.

## Audit

Tamper-evident chain (`audit::record`): `lockbox.create`, `lockbox.seal` (with the client address
from `clientAddress`, not the proxy peer), `lockbox.collect`, `lockbox.purge`, `lockbox.revoke`,
`lockbox.expire`, `lockbox.lost`. Titles may appear; values never can.

## Web

- Public page `/lockbox` (`web/src/features/lockbox`): reads the fragment, opens over `/ws/lockbox`,
  renders the template, seals with WebCrypto and submits. It refuses to run outside a secure context.
  Strict CSP on the route (`default-src 'none'`, nonce'd scripts, same-origin connect), `no-store`,
  `noindex`, and inputs that browsers and password managers will not offer to save.
- Console page **Lockboxes** (`web/src/features/lockboxes`): list, create with the console opener,
  open (collect, unwrap, decrypt, reveal and copy), purge, revoke.

## Delivery

1. Core, commands, contract and the public page.
2. Console page and console opener.
3. Desktop: Lockboxes section, device opener, notifications, 1Password export.

Later: recipient email verification (reusing the share email challenge), and the reverse direction
(sending a client a one-time secret).
