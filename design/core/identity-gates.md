# Identity checks before protected vaults open

Status: built (Cooper, 2026-12-02). Code: `core/include/auth/identity/Gate.hpp`, `core/src/auth/identity/Gate.cpp`,
`core/src/ops/VaultIdentity.cpp`, migration 178.

## Why

Optional security boundaries, all off by default, that make a person prove again "is this user who they say they
are?" before a protected vault's contents open. Two purposes: harden specific vaults, and keep AI agents out of them.
Cancelling or failing never signs anyone out, and every outcome is audited.

## Model

- **Where.** A vault opts in (`vault.require_identity_check`, `vault.identity.set`, `vh vault identity set`), or the
  node protects every vault (`auth.identity_check.all_vaults`). Super admins are not exempt.
- **One state.** A sign-in is *identity verified* on this node for `auth.identity_check.idle_seconds` (default 600,
  60..86400), sliding with each use of a protected vault. One check covers every protected vault. A sign-in is the
  refresh token's jti for the web and the device row for a paired device, so the ws sockets and the HTTP lanes of the
  same sign-in share it. It lives in memory and ends with `auth.identity.lock` (the Mac app calls it when it locks),
  sign-out, revocation and idle sign-out (`session::Manager::invalidate`).
- **The family.** `identity` is a step-up family that is not target-bound and not single use, and keeps no Grant: the
  answer sets the state above. Web: `auth.stepup.begin/finish` (passkey, password + TOTP, or the password alone for an
  account with no factor that need not have MFA). Device: the device approval key (`device.approval.challenge` family
  identity) or a console approval (`device.approval.request`).
- **Failures.** A wrong answer never revokes. Five within 15 minutes pause identity checks for that sign-in for 15
  minutes (`identity_check_paused {retry_after_seconds}`). `auth.stepup.cancel {family}` reports a dismissed prompt.
  Audited: `auth.identity.grant`, `.fail`, `.cancel`, `.lock`, `.refused` (agents), `vault.identity.set`.

## The one decision

`auth::identity::admit(vault)` decides for the caller in context. `rbac::resolver::Vault::has<FilesystemAction>` asks
it after RBAC granted, so every surface that lists, reads or writes contents goes through it (ws ops, `vh fs`, the
HTTP and device lanes, FUSE, the S3 gateway's permission checks, which also hide a protected bucket from
ListBuckets; a super admin's gateway shortcut defers to the resolver while a gate may apply). Share links ask it under
a `SurfaceScope` when a link is created, a share session starts and every share operation is authorized.

Who is asking comes from the request's thread context: the step-up `Scope` (ws router, CLI socket, `/mcp`), an
`HttpLane` (opened per request by `protocols/http/Session::serve`, given its session by `access::authenticate`), or a
`SurfaceScope` (S3 request, share use). Nothing in context means nobody (FUSE, background work): closed.

| Caller | Unverified, protected vault | Notes |
| --- | --- | --- |
| Web session, its HTTP lanes | `step_up_required {family: identity, vault_id}` | Opens once verified |
| Paired device (ws, HTTP lanes) | Same, methods `device_approval`, `console_approval` | Relayed: read-only, no methods |
| Host CLI (`vh fs`) | `identity_check_required_console` | No interactive step-up on the socket |
| Linked server (mirror wire) | Open | Its vault grant decides (daemon-internal) |
| Nobody (FUSE, background) | Closed (EACCES; hidden under the mount) | |

Under `QuietFilesystemDenials` (a listing's probe) a refusal is a quiet false. The vault list shows a protected vault
with its name and `identity_check` lock state (`browse` false until verified).

## What each gate stops for agents

| Gate | `/mcp`, `vh mcp`, scoped devices | S3 gateway | Share links | FUSE |
| --- | --- | --- | --- | --- |
| Off (default) | Nothing changes | Nothing changes | Nothing changes | Nothing changes |
| Vault or node gate on | `identity_check_required_person`, audited, never a step-up | Refused (bucket hidden) | Can't be made or used | Hidden |
| `allow_s3` | Still refused | Allowed, warned | (unchanged) | Hidden |
| `allow_shares` | Still refused | (unchanged) | Allowed, warned | Hidden |

The S3 gateway and share links can't ask a person, which is why they are refused unless the vault allows them, and
why every answer that configures or lists them for a protected vault carries a `warnings` entry.

## Changing a gate

- Turning a gate on needs nothing more than the vault's admin Edit permission.
- Turning a vault's gate off, allowing S3 or share links on a protected vault, or turning `all_vaults` off
  (`settings.update`) needs the caller's sign-in to be identity verified. Agents are refused. The host CLI is the trust
  anchor, as for step-up, and may.
- `vault.identity.set` answers what it cut off: enabled gateway credentials that reached the vault through a bucket
  bound to it, and live share links on it.

## Mirror

The mirror already carries vault settings (`vh_mirror_vault_state`): migration 178 adds
`identity: {required, allow_s3, allow_shares}` to the document and the three columns to the vault trigger, and the
mirror applies them, so a copy enforces what its core does. `vault.identity.set` on a copy is refused (`read_only`).
Mirror, sync, recovery and other daemon-internal paths do not ask the gate.

## Known limits

- Change-journal pushes (`protocols/ws/ChangeNotifier`) run without a caller: RBAC alone decides who follows a vault
  (`FollowScope`), and `pushesTo` decides each push. A protected vault's changes go only to sessions verified at that
  moment (a push doesn't slide the idle window); the others get nothing and catch up with `fs.changes.list` after
  verifying.
- The verified state is per node and in memory: a restart asks again.
