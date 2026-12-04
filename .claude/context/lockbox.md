# Lockbox

One-time sealed credential requests (#511). Spec: `design/core/lockbox.md` (envelope `LBX1`, template, link, openers,
commands). Vectors: `design/core/lockbox-vectors.json`, written by `tools/dev/lockbox_vectors.mjs` (`--check`), shared
with the web tests and Vaulthalla Desktop (`VHLockbox`).

## Model

- Core: `core/include/lockbox/*` (`Manager`, `SealedStore`, `Store`/query store, `Authorizer`, template and envelope
  validation). Not tied to a vault. Table `lockbox` (migration 175) holds metadata only.
- The sealed envelope lives in `lockbox::SealedStore` (memory, `SecretBytes`, lazy expiry, modelled on
  `device::Pairing`). Startup marks every `sealed` row `lost` (`lockbox::Hooks::install`, from
  `ProtocolService::runLoop`).
- Token `vhl_<uuid>_<secret>` through `share::Token`, domain `vh/lockbox-token/v1`, same sealed pepper.
- Permission `admin::LockboxPermissions` (`use`, `manage_all`), column `admin_role.lockbox_permissions`.
- ws: handlers in `core/src/protocols/ws/handler/lockbox/`. `/ws/lockbox` sets `SessionMode::LockboxPublic`.
- Web: `/lockboxes` is the console page (below). `/lockbox#<token>.<key>` renders `features/lockbox/LockboxPage.tsx`; sealing in `features/lockbox/seal.ts`
  (WebCrypto only); the route's CSP and headers in `features/lockbox/csp.ts`, applied by `middleware.ts`.

## Invariants

- The node never holds a key that opens an envelope and never decrypts one. Validation is structural.
- The envelope is never written to Postgres, a file or a log. Wipe on purge, revoke, expiry and every failed submit.
- `open → sealed` is one `UPDATE … WHERE state='open'`; the envelope is put in the store first and wiped if no row changed.
- A `/ws/lockbox` socket runs only `lockbox.public.open` and `lockbox.public.submit`, and no other session runs those
  (`Router::classifyCommand`). Management commands: console and unscoped device sessions; never share sessions, scoped
  devices (`isScopedDeviceForbidden`) or MCP (`mcp::familyExclusions`).
- Only the owner on the matching opener collects: a `device` lockbox from that device's session, a `console` one from a
  console session. `manage_all` lists, reads templates, revokes and deletes; it never collects.
- The recipient key travels only in the link fragment. The page must seal to that key, never to anything the node sends.
- `/lockbox` keeps its strict per-request CSP (`default-src 'none'`) as the route's only CSP from Next.js; every other
  page gets the console policy (`src/lib/csp.ts`) from the same middleware, and `next.config.ts` sends a CSP only for
  the paths the middleware skips. It is rendered per request for the nonce, and has no `type="password"` inputs.

## Proof

- `Lockbox*`, `WsLockbox*` unit suites; `web/src/features/lockbox/*.test.ts`; `node tools/dev/lockbox_vectors.mjs --check`.
- `web/tests/e2e/lockbox.spec.ts` scripts the socket and fails on any CSP violation. Run it against a production build
  (`VAULTHALLA_E2E_OFFLINE=1 VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=…`): the development server relaxes
  the policy.

## Console page and opener

- `/lockboxes` (`features/lockboxes`, nav item next to Shares): shown with the `lockbox.v1` capability (`meta.hello`,
  `lib/hello.ts`) and `admin.lockbox.use` or `admin.lockbox.manage_all` (nav signal `lockbox`, `access.ts`). List from
  `lockbox.list` (`scope: "all"` view for manage_all, polled 30 s), refetched on every `lockbox.changed` push and socket
  reopen. Row actions by state in `model.ts` `actionsFor`; "Send again" fills the create dialog from `lockbox.get`'s
  template (`draft.ts` `draftFromTemplate`).
- Create (`CreateLockboxDialog`, lazy): `draft.ts` builds the template (ids `f1..fN` by position, checked with the public
  page's `parseTemplate`); `wrap.ts` `createOpener` makes the P-256 pair and wraps the PKCS#8 (AES-256-GCM) under a
  passkey PRF key (HKDF-SHA-256, empty salt, info `vh/lockbox/wrap/v1`) or PBKDF2-SHA-256 (600 000 iterations, NFC
  passphrase, at least 12 characters). The link is `lockboxLink(origin, public_url_path, key)`, shown once.
- The wrap carries two members beyond the spec's list, both needed: `public_key` (the AAD is the recipient key, which
  the opener has nowhere else) and `template_sha256`; the AAD is `public_key ‖ template_sha256`, so a node can't rebind a
  wrap to another key or a changed question. Unwrap checks `public_key` against `opener_key_sha256` and the unwrapped key.
- PRF (`prf.ts`): offered when `auth.mfa.status` lists a usable passkey and `PublicKeyCredential.getClientCapabilities()`
  doesn't say `extension:prf` is false; decided by the ceremony (no PRF result → passphrase). The rpId is the browser's
  default (the page's host): a signed-in socket has no command that lists credentials without starting a ceremony.
- Open (`OpenLockboxDialog`, lazy): `lockbox.get` → unlock → `lockbox.collect` only after the key unwrapped →
  `opener.ts` `openSealed` (refuses a template whose hash differs from the wrap's or the envelope's) → values in component
  state only, never the query cache or storage → "delete from the server" (`lockbox.purge`) or keep.
- Proof: `features/lockboxes/*.test.ts`; `tests/e2e/lockboxes.spec.ts` (offline, scripted socket: create with a
  passphrase, link once, sealed by push, open, purge).

## Not built yet

Desktop section and device opener.
