# Accounts, ownership and audits across linked servers

Status: design, phase 0 of the server mirror plan (2026-11-25), partly superseded by Cooper's decision of the same day
(below; superseded paragraphs are marked). Phase 1b (folder and symlink ids, the remote-account groundwork) is built:
migrations 158/159, see the "As built (phase 1b)" notes; so is the mirror server's vault role as a ceiling, its
storage and the mirror's rule (phase 2 wave 2, migration 162: "As built: the mirror server's vault role"); the rest
is not implemented. It covers how two
linked servers refer to the same person, who owns a mirrored vault, who may use and administer it, how two existing
servers become one deployment, and how audits stay effective. The link is in [`link.md`](link.md); what travels for a
vault's files is in [`mirror.md`](mirror.md).

## Decided and given

- **The owner of a mirrored vault is its owner on the core server; the other server takes part through a vault
  policy** (Cooper's direction, 2026-11-25). This needs shared users, which this document supplies.
- **A full 1:1 deployment mirror, accounts and settings included, is wanted** (Cooper, 2026-11-25). It is designed
  here and built after vault mirroring works.
- **Every change to a mirrored vault commits on its core first** (`mirror.md`). Account and access changes follow the
  same rule.
- **A mirror can detach without the core's consent** (Cooper, 2026-11-25), so the permission for it cannot live in
  anything the core governs.
- **Audits must stay effective** (Cooper, 2026-11-25).
- **The mirror's permissions are a role held by the mirror server** (Cooper, 2026-11-25, superseding parts of this
  document). The role is a default per link, overridable per vault, and acts as a ceiling: the core checks every
  change that arrives from that server against it. Shared role rows and grant forwarding are dropped. The role is
  owned by the core and read-only on the mirror, shown with the owning server as a tag. Paragraphs this replaces are
  marked **(superseded 2026-11-25)**.
- **Who on the mirror may use a mirrored vault** (Cooper, 2026-11-25): by default only the mirror's super admins,
  under the server's ceiling. The core may add more of the mirror's accounts to the policy, each with a role under
  the ceiling and optional per-vault overrides. That list is core-owned and read-only on the mirror. The mirror
  enforces it and the core re-checks each change against the named account; the ceiling stays the security
  boundary, because the core cannot verify who signed in on the mirror. The super-admins-only default ships with
  vault mirroring; adding named accounts follows, since it needs the mirror to send its account list.
- **How an added account is named** (Cooper, 2026-11-25): by its integer id on its home server, with no second id.
  PostgreSQL never reissues a serial id in normal running, even after a delete. A restore from an older backup winds
  the sequence back, so a rule names the account by id **and its creation time** (`users.created_at`): a reissued id
  has a different creation time and the old rule does not match it. The link also detects a restore, because the
  restored server reports an older position than it last acknowledged (`mirror.md`), and that server's added
  accounts are held until an admin confirms them. An account of another server is otherwise named for attribution
  only (an owner, "last modified by", an audit line), as a remote account.
- **Decided in this design** (Claude, 2026-11-25, under the standing instruction of 2026-11-14 to decide, build and
  log; entries in the decisions log on Cooper's Desktop; Cooper has not reviewed them and may overturn any): the two
  sharing depths, "accounts are never matched by name", and the local effect of removals. They are marked
  **(design decision)** where they appear.

## As built: the mirror server's vault role (phase 2 wave 2, migration 162)

The permission model and its storage, built 2026-11-25 under Cooper's decisions above. Nothing transmits the role
between servers yet (the mirror protocol is the next wave) and nothing enforces it on submitted changes (a later wave
calls the resolver below). Experimental and off by default, like the rest of linking.

**On the core.**

- **Storage.** `vault_role_assignments.subject_type` gains `peer`: the subject is a `peer` row (a trigger refuses any
  other id; a peer assignment takes no path override, refused by the database and by `ops::roles`). The link's default
  is `peer_vault_policy` (peer, vault role or NULL for none, who set it, when); a role that is some link's default
  can't be deleted. A peer is no identity: its assignments touch no user or group in `identity_change_log`.
- **Precedence** (`rbac::resolver::PeerVault::role`, one snapshot): an unlinked (revoked) or unknown server, or a
  deleted vault: nothing, whatever rows remain; else the per-vault assignment; else the link's default; else nothing.
  **"No access" is an assignment of the built-in role `implicit_deny`**, recognised by name (as the S3 gateway already
  does) and granting nothing whatever that role's bits say, so editing the role can't open it; the link's default
  refuses it (no default already grants nothing). Only the peer's own rows are read: no user's, group's or admin
  role's row can give a linked server anything.
- **The API the next waves call.** `role(peer, vault)` answers the role that applies (or would, for an offer to name
  it), its source and its definition: the core tells the mirror its name and actual permissions from it, never an
  id. `may(peer, vault, action, path, exists, isDirectory)` answers whether a submitted change is within it, and only
  for a vault this server is the core of and mirrors with that server: the link's default applies to every vault
  mirrored over the link and to nothing else. Nothing calls `may()` yet, and a peer session runs only the peer wire
  set, so nothing a linked server does reaches anything here.
- **Who may** (design decision, from how the server governs vault role assignment and the global vault policy:
  "someone on the core who may manage vault policies"): a person, on the host socket,
  in the console or on a full-access, directly connected device's session, never an agent, a scoped or a relayed
  device (`peer_forbidden`), a system-only or non-authorizing account; per vault, the right to assign or remove vault
  roles on that vault, exactly as for a user or a group (`vault.roles.assign|revoke` from the actor's global vault
  policy in the vault's scope; super admins); the link's default, which reaches every vault mirrored over the link
  whoever owns it, that right in every scope (self, admin and user) to set it and `vault.roles.view` in every scope
  to read it. Setting either is an identity.admin step-up in the console, like every vault role assignment. Audited
  `peer.policy.set` and `rbac.vault_role.assign|unassign`, naming the server by its row and node id.
- **Commands.** `vh peer policy show|set <server> [<role>|none]`, ws `peer.policy.get|set`; the per-vault role through
  the existing `vh vault role assign|remove <vault> <role> --peer <server>` and `role.vault.assign|unassign` with
  `subject_type: peer`. `vh vault role list` and `roles.vault.list.assigned` show a peer's assignment with its name,
  node id and whether it is unlinked.

**On the mirror.**

- **Storage.** The vault's `mirror_vault` row records what the core granted this server: `granted_role_name`, the four
  permission columns in `vault_role`'s layout, `granted_by_node` and `granted_at`, all or none and never on a `core`
  row. Only `db::query::mirror` writes them (`MirrorVaults::recordGrant|clearGrant`, and `startMirror` for a held row:
  tests and the next wave's applier); nothing local edits them.
- **The rule** (`rbac::mirrored`): for a vault whose role here is `mirror` (and `orphaned`, design decision: a copy
  the core stopped following is still another server's vault until it is detached, and letting local rows take effect
  at that moment would be a grant nobody committed, invariant 4), a local account's effective permissions are exactly
  the granted role's if it is a super admin of this server, and none otherwise; no grant recorded, nobody. It applies
  in `rbac::resolver::Vault::has` (every vault permission; super admins no longer short-circuit there),
  `fs::policy::Evaluator` (filesystem actions; the grant is a whole role, no overrides), `resolver::Admin` for
  `admin.vaults.*` (no admin role's vault powers; a super admin keeps View and ViewStats, design decision: that the
  vault exists and its size, never Edit or Remove, whose changes commit on the core or are the mirror's own Detach
  permission, later), the listing shortcut (`fs::visibility`), the S3 gateway (principal checks, and the shortcut
  in `ObjectStore::requireRbacPermission`), `ops::s3_gateway`'s principal checks, and `vh vault list --accessible`.
- **Showing it.** The vault's access listing, for this server's super admins only, starts with the core's grant
  (`subject_type: server`, `owned_by {peer_id, node_id, name}`, `editable: false`, `in_effect: true`) and lists any
  local rows with `in_effect: false`; every assignment and override write on the vault is refused (`conflict`).
- **The hot path.** `rbac::mirrored::find(vault)` is one atomic load while no vault is held here (every server
  today); otherwise one more load of an immutable snapshot and a hash lookup. The snapshot is loaded at startup
  before any engine serves (a failure stops the daemon, as for the upstream bucket locks), republished by every
  `MirrorVaults` write that adds, changes or removes a held row or its grant before that write returns, and by the
  `MirrorAccessWatcher` service within a second of an out-of-band change (psql); each change bumps
  `rbac::policyEpoch()`. Removing the row restores ordinary resolution at once.
- **Not changed** (other trees or later pieces): FUSE's own shortcuts for the mount root and a vault's root entry
  (`fuse/Resolver.cpp`: a super admin or the owner sees the root entry; what is inside it is the evaluator's), and
  admin-level key, recovery, read-grant and pricing operations, which keep their own admin permissions.

## Today

- `users.id`, `groups.id`, `vault_role.id` and `admin_role.id` are per-server serials. `users.name` and `users.email`
  are unique per server (`deploy/psql/010_auth.sql`); nothing says two rows on two servers are one person.
- `vault.owner_id`, `fs_entry.created_by` and `last_modified_by`, `vault_role_assignments.subject_id` and
  `audit_event.actor_id` are those integers.
- `vault_role_assignments.subject_type` is `user` or `group` (`deploy/psql/060_acl.sql:92-101`).
- `identity_change_log` records every change to users, groups and role templates in commit order
  (`deploy/psql/108_identity_revision.sql`). Password, last-login and timestamp changes are deliberately left out.
- The audit trail is a hash chain per server (`audit_event.prev_hash`, `hash`) with chain heads signed by the
  server's attestation key and naming its node id (`audit_head`, `deploy/psql/117_audit_trail.sql`).
- Built-in principals are flagged `protected` or `system_only` (`deploy/psql/083`).

## How an account is named across servers

An account (or group) of another server is named by its home server's node id and its integer id there
(`home_node`, `home_id`), with its name alongside for display. Local integer ids are unchanged, stay the only key on
their own server, and nothing is assigned to existing accounts. There is no second, shared id on accounts, groups or
roles (Cooper, 2026-11-25): a mirror's permissions apply to the mirror server as a ceiling, not to individual
accounts, so no account is ever matched across servers for permission, and a server's own id is already a stable
name once the server is said.

- Everything that crosses the link names a principal as `{home_node, home_id, kind, name}`. The receiving server
  looks the pair up among its remote accounts and creates one when it has none.
- Built-in accounts are named like any other: the other server's `root`, `system` and `admin` appear as remote
  accounts, shown qualified ("admin (vps)"). Nothing makes them the same as this server's own.
- Roles get no id that crosses the link: custom roles differ and built-in roles can be edited, so nothing guarantees
  that two servers' roles are the same.

### As built (phase 1b, migrations 158/159)

- **Columns.** `home_node TEXT`, `home_id INTEGER` and `remote BOOLEAN NOT NULL DEFAULT FALSE` on `users` and
  `groups`. A remote row has `home_node` and `home_id` both set, a local row both NULL, and `(home_node, home_id)`
  is unique among remote rows of each table. Existing rows are local and unchanged.
- **Folder and symlink ids.** `directories.uid`, `symlinks.uid` and `recovery_snapshot.uid` are assigned at insert
  for every vault and NOT NULL (`mirror.md`, "Permanent ids for every entry").
- **Two files, not one.** 158 adds the remote-account columns and rules, its deployer data step backfills folders,
  symlinks, snapshots and trash in the same transaction, and 159 checks that nothing was missed before it adds NOT
  NULL: the pattern of 122/123 for `vault.uid` and `files.object_uid`, because the backfill has to run between them.

## Sharing depth

Each link has one depth (`peer.sharing`, `link.md`), raised from the first to the second by the join below.

| | `identities` | `full` (a deployment mirror) |
|---|---|---|
| For | Mirroring chosen vaults between servers that keep their own accounts | One Vaulthalla on two machines |
| Shared | The people and groups a mirrored vault's files name, for attribution (superseded 2026-11-25: no roles or access lists) | Every account, group, role, assignment, share, shared setting and credential |
| The other server's people appear as | Remote accounts | Ordinary accounts that sign in on either server |

### Remote accounts

A remote account is a row in `users` (or `groups`) with `remote = true`, `home_node` set to the peer and `home_id` to
its id there. It exists so that an owner, "last modified by" and an audit line can name a real person: for
attribution only (Cooper, 2026-11-25), never for permission.

- It **cannot sign in**: it has no password hash, no factors and no sessions, and every authentication path refuses
  it at the one place identities are loaded for authorisation.
- It **holds no admin role** and no global vault policy.
- It is **shown qualified** wherever it could be confused with a local account: "cooper (vps)". The uniqueness of
  `users.name` narrows to local accounts.
- It is **created by the stream**, never by hand: the record for a principal always arrives before the first change
  that names it.
- Raising the link to `full` fills the same rows in with credentials. There is no second kind of account.

As built (phase 1b): `UserState::authorizing()` is false for a remote account, which is the one check every
authentication path and every resolver already make (password sign-in also only ever looks up local names; a remote
group is left out of a member's authorization view). The database refuses a remote account with a password hash, a
Linux uid or gid, a protected or system-only flag, or without both `home_node` and `home_id` (`users_remote_check`,
`groups_remote_check`), a local account or group becoming remote, and every credential, admin-role or global-policy
row naming a remote account (`vh_refuse_remote_account`). `users.name`, `users.email` and `groups.name` are unique
among local rows only (design decision: email and group names narrow too, for the same reason as user names). The
account writes refuse to create or edit a remote row; nothing creates one yet. A vault role assignment naming one
takes no effect.

## A mirrored vault's owner and access list

**(Superseded 2026-11-25, except the owner.)** The mirror's permissions are now a role held by the mirror server, a
ceiling, with the mirror's super admins allowed by default and further accounts added by the core (see "Decided and
given"); the access-list, "who decides" and "changing it" text below is kept for the record and is not the first
version's design.

- **Owner.** One owner, the vault's owner on its core, named by `(home_node, home_id)`. `vault.owner_id` on the
  mirror points at the local row for it, a remote account if the person has no account there.
  On the core it is always a local account (Cooper, 2026-12-02). A server that becomes the core (take over, planned
  switch) gives the vault one in the same transaction: the account named in the take over, else the current owner if
  it is local and active, else the person taking over, else (a switch the other server decided) the built-in `admin`
  (`MirrorVaults::homeOwner`; detach resolves the same way, `ops::mirrors::homeOwner`). A name that owner holds
  already refuses before anything changes (a switch is abandoned at its prepare). The change is the new term's first
  logged change, so the old core, once it follows, shows that account as the owner, a remote account there.
  A relink that makes this server the core does the same in the transaction that prepares the core (the person
  relinking acts there; on the server that approved, its approver), checked before either server changes anything
  (`mirror_owner_name_taken`); the core's first copy carries the owner to the mirror. Detach refuses a name the new
  owner holds already, before anything changes.
- **Access list.** `vault_role_assignments` and `vault_permission_overrides` for a mirrored vault are shared vault
  state, identical on both servers. An access-list entry travels as the person plus the role that person has on the
  core, by name and with its actual permissions; the mirror stores what it was told for that vault and never matches
  it to one of its own roles. When the core edits the role, the affected entries are sent again.
- **The peer in the access list.** `vault_role_assignments.subject_type` gains `peer`. The mirror server holds a vault
  role on every vault it mirrors. That role is the ceiling on what the core accepts from it: a mirror people work on
  holds a writing role, a standby holds a reading one and can submit nothing.
- **Where an entry takes effect.** Wherever its person can sign in. An entry for a remote account does nothing on
  the server where that account is remote, and is still listed there.
- **Who decides on the mirror.** For a mirrored vault the mirror resolves permissions from the shared access list
  alone. Its own server-wide sources (admin roles, a user's global vault policy) do not apply to that vault, so a
  super admin of the mirror is not thereby an admin of a vault whose core is elsewhere. On the core, the core's
  admin roles apply as they do for any vault.
- **Who checks.** Both. The mirror checks before applying a change locally; the core checks again, for the named
  person, before committing it (`mirror.md`). A person who is a remote account on the core has exactly the rights the
  access list gives them and nothing more.

This is enforced in Vaulthalla. The mirror's operating-system administrator holds the files and the keys, and no
access list changes that.

### Changing it

A change to the owner, an access-list entry, an override or a shared role is a change like any other: it commits on
the core, and it is made by someone the access list itself allows (the owner, or a role with the manage-access
permission), from either server. Made on the mirror, it is submitted to the core and takes effect when the core
confirms it.

**Removals take effect locally at once (design decision).** Revoking a role, removing an entry, deactivating an account and
revoking a device also apply immediately on the server where they are made, with the link up or down, and are then
submitted to the core. Mechanically the server writes a local denial that its resolver consults first
(`mirror_local_denial`: subject uid, vault uid or all, who, when), and deletes it when the core's stream carries the
real removal.

- A removal can therefore never be undone by the stream.
- A grant can never appear on one server without the core having committed it.
- If the core refuses the removal (the person who made it had no right to), the local denial is lifted and the
  refusal is audited on both sides.

### The permission to leave

Detaching a mirrored vault and taking over as its core are **admin permissions on the mirror server**, outside the
shared access list: "Detach mirrored vaults" and "Take over as core" (`mirror.md`). Super admins hold both. With
`identities` sharing, the mirror's admin roles are its own. With `full` sharing, admin roles are shared, so these
two are held by super admins by definition and cannot be removed from that role: a deployment can never reach a
state in which nobody on the surviving server may act.

## Attribution

- `fs_entry.created_by` and `last_modified_by` travel as `(home_node, home_id)` and are stored as the local row for
  that pair (a remote account where the person has none).
- A change submitted from the mirror names the acting person by the mirror's node id and the account's id there. The core records that person, not the peer, as
  the one who changed the file; the peer is recorded as how the change arrived.

## Deployment mirror (`full`)

One directory, one set of settings, every vault mirrored. One server is the **core for the directory**; a vault's
core is, by default, the same server.

### What is shared

| Item | Shared | How |
|---|---|---|
| Users, groups, memberships, admin and vault roles, assignments, global vault policies | Yes | In `identity_change_log` order; how a row is identified across the two directories (and roles shared as rows) is designed with the join (phase 4), not before |
| Password hashes | Yes | As stored: self-contained Argon2id strings with no host secret in them (`core/src/crypto/util/hash.cpp:54-65`) |
| TOTP seeds | Yes | Sealed under a host secret with the local user id in the AAD (`deploy/psql/120_mfa_factors.sql`); unsealed, wrapped to the peer's wrap key, and sealed again there under its own secret and id |
| MFA recovery codes | Yes | Their hashes use a host pepper (`mfa_pepper`); the pepper is wrapped to the peer once, at the join |
| Passkeys | The credential rows, yes | Usable on a server only if both are served under the same `auth.webauthn.rp_id`. The join says so when they differ |
| Storage API keys, S3 gateway access keys | Yes | Secrets wrapped to the peer's wrap key |
| Share links | Yes | The share-token pepper is wrapped to the peer at the join, so a link resolves on either host name |
| Paired devices | Yes | The `devices` rows by owner. The core tells each connected device the mirror's fingerprint and endpoints over its authenticated session, and the device adds the node without pairing again |
| Shared settings | Yes | Each setting is classified `shared` or `machine` in the settings schema; only `shared` ones travel |
| Sessions, refresh tokens, the JWT secret | No | Signing in is per server |
| The server's own keys, TLS, paths, ports, host names, listener and endpoint settings | No | Machine settings |

Every secret in this table moves only inside a message sealed to the peer's wrap key (`link.md`), never as a field
of an ordinary wire message, and is sealed to the receiving machine on arrival.

### After the join

- Directory and settings changes commit on the directory's core, in order, and stream to the mirror. Made on the
  mirror, they are submitted to the core, exactly like a file change.
- Sign-in works on either server whether or not the link is up, because each holds the credentials.
- A password or factor change made on the mirror while the link is down is refused with the reason. Removals still
  apply locally, as above.
- The directory's core moves with the planned switch and the forced promotion of `mirror.md`.

### The join: making two servers one deployment

The server that stays authoritative is the base. The other joins it. The join is an **adoption**: the joining server
takes on the base's directory. It is never an automatic merge of two directories.

1. **Plan.** `vh peer join --plan` (or the console) lists every account, group, role, vault, share and shared
   setting on the joining server and what the join would do with each. It changes nothing.
2. **Resolve every local account.** For each user and group on the joining server, one of:

   | Resolution | Effect |
   |---|---|
   | *Same as* a base account | The local row becomes the base account. Its vaults, files, roles and history follow, because they refer to the row. The base's name, email and credentials replace the local ones |
   | *Add* | The account becomes a shared account. Refused while its name or email collides with a base account |
   | *Remove* | The account is deactivated. Vaults it owns must be given an owner first |

3. **Accounts are never matched by name or email alone (design decision).** Two servers can each have a "cooper" who are
   different people, and matching them would hand one person the other's vaults. The join proposes a match only on
   evidence:
   - the built-in system principal (`system`), by its flags (system-only, protected): it never signs in and holds
     nothing a person acts through. `admin` and `root` are proposed only on the evidence below, like any account;
   - a Desktop paired with both servers, which shows that one person controls its account on each;
   - an explicit choice by the super admin running the join.
4. **Roles** with the same name and the same permissions are offered as the same role; any other clash is renamed.
5. **Settings.** The base's shared settings replace the joining server's. The plan lists each difference.
6. **Commit.** After approval, the accounts are joined, the base's directory streams in, secrets are wrapped across,
   and the link's depth becomes `full`. Every step is resumable; a failure leaves the link at `identities` with
   nothing half-shared.
7. **Vaults.** Each vault of either server becomes a mirrored vault with its current server as its core. The join
   ends by offering to move every core to the base.

A server with only its built-in accounts and no vaults joins with one question: whether its `admin` (and `root`) is
the base's, on the evidence above.

## Audits

- **One ordered record per vault.** The core's trail holds every change to a mirrored vault, each naming the person
  by the server they acted on and their id and name there, and the origin there (web, CLI, device).
- **The chain format does not change.** An event for a change that arrived over the link names the peer, the
  account's id there and its name in `origin` and the details, and the details carry the originating server's event
  sequence number. Built with the link's mirror work, not in phase 1b.
- **Each server sends its trail to its peer.** Events travel with the signed chain heads that exist today. The
  receiver verifies the hash chain and the head signatures against the attestation key it pinned at pairing, and
  stores them read-only as that server's trail (`peer_audit_event`). Either console shows both trails, merged by
  time or filtered by server.
- **With `identities` sharing** a server sends in full only the events about mirrored vaults, shared principals and
  the link. Every other event travels as its sequence number and hash alone, so the chain still verifies end to end
  and nothing else is disclosed. With `full` sharing every event travels in full.
- **What this adds over one server.** A server cannot rewrite or truncate its history unnoticed: its peer holds the
  chain and the signed heads.
- **What stays a matter of trust.** The core verifies that the named person is allowed to make a change. That it
  was that person who signed in on the mirror is the mirror's word.

## Invariants (each gets a test)

1. A remote account can authenticate through no path: password, passkey, token, device, share or `vh`.
2. A principal record always precedes the first stream entry that names it.
3. On the mirror, no server-wide role or policy grants access to a mirrored vault.
4. No grant takes effect on either server before the core has committed it.
5. A removal made on either server is effective there immediately and is never undone by the stream.
6. The join changes nothing before approval, and matches no account on its name or email alone.
7. No secret crosses the link outside a message sealed to the peer's wrap key.
8. A received trail whose chain or signed head does not verify is refused and reported, never stored.
9. With `full` sharing, super admins always hold "Detach mirrored vaults" and "Take over as core".

## Work items

1. Migration: `home_node`, `home_id`, `remote`, `subject_type = 'peer'`, `mirror_local_denial`, `peer_audit_event`.
   (Built: `home_node`, `home_id`, `remote`, in 158/159; `subject_type = 'peer'`, the link's default and the mirror's
   grant in 162. `peer_audit_event` needs the link; `mirror_local_denial` and per-person access lists are superseded,
   2026-11-25.)
2. Identity loading: remote accounts refused for authentication in one place; the resolver's rule for mirrored
   vaults; local denials. (Built: the first two; the rule as "As built: the mirror server's vault role" says.)
3. The principal record and its stream (`peer.identity.*`), ahead of first use.
4. Shared access lists and roles for mirrored vaults, on the submit-and-confirm path of `mirror.md`.
5. Audit: the new fields, the trail exchange with withheld events as hashes, verification, the merged view.
6. `full` sharing: the directory and credential streams, the sealed secret transfer, the settings classification.
7. The join: plan, resolutions, evidence-based proposals, the resumable commit.
8. Devices shared across a deployment, and the notice that gives a device its second node (server and Desktop).
9. Console and Desktop: remote accounts in user lists and access lists, the join, both audit trails.

Items 1 to 5 belong to phases 1 and 2 of the plan; 6 to 8 to phase 4.

## Open

- **A vault name already taken on the mirror.** `vault.name` is unique per server. Proposed: the mirror shows the
  vault as "name (vps)" and keeps the shared name for the core.
- **Linux uids and gids.** A remote account has none, so on the mirror's mounted filesystem its files appear owned
  by the vault's service owner. With `full` sharing, `linux_uid` is a machine setting per account unless both
  servers are told to share uid numbers.
