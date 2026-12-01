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
- Web: `/lockbox#<token>.<key>` renders `features/lockbox/LockboxPage.tsx`; sealing in `features/lockbox/seal.ts`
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
- `/lockbox` keeps its strict per-request CSP as the route's only CSP from Next.js (`next.config.ts` skips it), is
  rendered per request for the nonce, and has no `type="password"` inputs.

## Proof

- `Lockbox*`, `WsLockbox*` unit suites; `web/src/features/lockbox/*.test.ts`; `node tools/dev/lockbox_vectors.mjs --check`.
- `web/tests/e2e/lockbox.spec.ts` scripts the socket and fails on any CSP violation. Run it against a production build
  (`VAULTHALLA_E2E_OFFLINE=1 VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=…`): the development server relaxes
  the policy.

## Not built yet

Console Lockboxes page and console opener; Desktop section and device opener; operator docs under `docs/`.
