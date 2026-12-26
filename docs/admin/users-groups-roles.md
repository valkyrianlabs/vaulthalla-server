---
title: Users, Groups, And Roles
description: Create users and groups, choose admin roles and vault roles, assign vault access, and see which permission names each role can hold.
order: 5
status: published
tags:
  - admin
  - users
  - roles
  - permissions
---

# Users, Groups, And Roles

Vaulthalla separates who someone is (an application user, optionally tied to a Linux account), what they may administer
(an **admin role**) and what they may do inside a vault (a **vault role**). Groups hand the same vault role to several
people at once.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Quick answer: give someone access to a vault

```bash
vh user create alice --role unprivileged --email alice@example.com   # prints a generated password once
vh role vault list                                                   # find the vault role's id
vh vault role assign archive <role-id> --user alice
```

An account on the `unprivileged` admin role reaches a vault through a vault role assignment. To give a whole team the
same access, create a group and assign the role to it with `--group` instead of `--user` (see [Groups](#groups)).

If the account was created for someone who also uses `vh` on the host, add `--linux-uid <uid>`. The web console does
the same from **Users**.

## Identity Model

::docs-table[Identity model]{kind="terms"}
| Term | Meaning |
| --- | --- |
| Linux user | Controls local host login and access to the CLI socket. |
| Application user | The Vaulthalla identity used for permissions and audit records. |
| `linux_uid` | Optional mapping from a Linux UID to an application user, so `vh` run by that Linux user acts as that account. |
| Group | A team that receives vault roles together; optionally mapped to a Linux GID. |
| Admin role | Instance-level administration permissions (`admin.*`). |
| Vault role | Vault-level data and management permissions (`vault.*`). |

Bind the first CLI admin deliberately during [First Run](/getting-started/first-run). The web console groups all of this
under **Access**: Users, Groups and Roles (admin and vault roles in one list, with a grouped permission editor). Use
`vh` for scripts and recovery.

## Users

::docs-table[User commands]{kind="commands"}
| Command | What it does |
| --- | --- |
| `vh user create <name> --role <role> [--email …] [--linux-uid …]` | Create an account and its default vault. Prints a generated password once. |
| `vh user info <name>` | Show an account. |
| `vh user update <name> --email … / --linux-uid … / --role …` | Change the email, the Linux UID binding or the admin role. |
| `vh user update <name> --disable` / `--enable` | Deactivate or reactivate the account. |
| `vh user delete <name> [--transfer-to <user>] [--yes]` | Delete the account. Without `--transfer-to` its vaults are destroyed. |

```bash
vh user delete alice                      # asks first; her vaults are destroyed
vh user delete alice --transfer-to bob    # asks first; her vaults go to bob
vh user delete alice --yes                # no question (scripts)
```

Deleting an account always asks: "Are you sure you wish to delete this user? The user's existing vaults will be destroyed unless ownership is transferred." The web console asks the same in its delete dialog, where you can pick who receives the vaults. Every vault is checked before anything changes, so a refused transfer or removal leaves the account and its vaults as they were.

Transferring vault ownership, here or with `vh vault update <id> --owner <user>` / the vault edit page, is limited to administrators: it needs an admin account, edit rights on the vault, and the right to create vaults for the new owner. The new owner can't already have a vault with the same name.

A vault created on this server is owned by an account of this server. On a server with mirrored vaults the user list also shows *remote accounts*: people of a linked server, kept so a mirrored copy can show who owns and changed it. The user list marks each one (`remote`, with the linked server's name in `home_node_name`), they can't sign in here, and can't be the owner of a new, recovered or transferred vault.

### The super admin

The built-in super admin user and role are protected from ordinary mutation paths. The super admin can't be renamed, because the daemon looks it up by name. Its web console password starts as a generated, per-install one; see [Web Console](/getting-started/web-console#first-login). Change it with `vh setup set-super-admin-password`, run as the Linux user bound as the super admin.

### Rules that apply on the CLI and in the web console

- An account whose admin role grants anything beyond managing its owner's own vaults and keys is an *admin account*. Creating, editing, deleting or resetting the password of an admin account needs the `admin.identities.admins.*` permissions; plain accounts use `admin.identities.users.*`.
- Nobody can assign a role that grants admin permissions they don't hold. Nobody can edit, delete, deactivate or reset the password of an account whose role exceeds their own.
- Nobody can change their own role, Linux UID binding or active state, or delete their own account. Ask another administrator.
- An account's global vault policy (what it may do in vaults through no specific vault role) is seeded from its role when the role is assigned (the built-in role's preset), then belongs to the account. `unprivileged` grants none, and custom roles seed `unprivileged`: such accounts reach a vault, their own default vault included, through a vault role assignment.
- Deleting, deactivating, re-roling or resetting the password of an account ends all of its sessions immediately. A deactivated account can't log in.
- Signing out of the web console signs out every open tab of that browser. The account's other browsers and paired devices stay signed in; end those under **Account › Security**.
- `vh user create` creates the account's default vault, as the web console does, and prints a generated password once.

### Multi-factor sign-in for another account

Who must use a second factor is the `auth.mfa.policy` setting (see [Configuration](/reference/configuration)).
Administrators manage another account's factors from its page (**Users › a user › Sign-in factors**) or with `vh`:

```bash
vh user mfa status alice
vh user mfa require alice            # whatever the policy says; --off to undo
vh user mfa reset alice --reason "lost phone, verified by phone call"
```

The recovery steps, the cooldown and what each path signs out are in [Multi-Factor Sign-In](/admin/mfa#recovery). In short:

- **Who:** whoever may reset the account's password. A super admin's MFA only another super admin. In the console,
  never your own account (manage it in **Account › Security**); with `vh`, the Linux user bound to an account may
  reset that account's own MFA, which is how a sole super admin recovers. `sudo`/root is refused.
- **Reset** is for an account that lost every factor. Its passkeys and authenticator apps are disabled (kept for the
  audit trail), its recovery codes voided, every session signed out, and its paired devices' key-backup grants
  revoked (the devices stay paired and keep syncing). It sets up a new factor at its next sign-in. Until the recovery
  cooldown ends (`auth.mfa.recovery_cooldown_hours`, 24 hours by default), it can't export keys, approve devices,
  manage accounts or roles, change secrets or settings. The account and the security recipients are emailed.
- In the console, resetting asks for a step-up (your passkey, or password and authenticator code); requiring MFA too.
- A password reset never touches factors: MFA still applies at the next sign-in. The last factor of an account that
  must have MFA can't be removed.
- **Lost a factor but kept the recovery codes?** Sign in with the password and a recovery code. Every other browser
  is signed out, the key-backup grants of the account's paired devices are revoked (revoke any device you lost in **Account › Security**), and
  the same cooldown applies while you set up a new factor and new codes.
- Five failed second factors in a row delay the account's next attempt by a minute, doubling up to 15 minutes; it is
  never locked. The tenth emails the account and the security recipients.

## Groups

```bash
vh group create operators --desc "Operations team" --linux-gid 2001
vh group user add operators alice
vh group user remove operators alice
vh group users operators
```

Use groups for vault access whenever more than one person should receive the same vault permissions.

## Admin Roles

An admin role decides what an account may administer on the whole server. The built-in roles cover common jobs; list
what your install has with `vh role admin list`.

::docs-table[Built-in admin roles]{kind="generic"}
| Role | Meant for |
| --- | --- |
| `unprivileged` | No administrative privileges. The starting point for custom roles. |
| `auditor` | Read-only inspection, auditing and operational visibility. |
| `support` | User assistance and troubleshooting with limited visibility. |
| `identity_admin` | User, group and identity lifecycle management. |
| `security_admin` | Audits, authentication settings and sensitive key material. |
| `platform_operator` | Infrastructure, service control, sync and platform key management. |
| `vault_admin` | Vault governance and lifecycle. |
| `admin` | Broad organizational control across identities, vaults, settings, roles and keys. |
| `super_admin` | Unrestricted. Protected from ordinary changes. |
| `key_custodian` | Highly restricted: encryption key custody and related key operations. |

Grant only the permissions an operator's job needs. To create a role, name it and pass the permissions as
`--allow-<permission>` flags, as `vh permission --type user` lists them:

```bash
vh permission --type user
vh role admin create audit_reader --description "Read-only audit access" --allow-audit-view
vh role admin create user_ops --allow-users-view --allow-users-edit
```

To start from an existing role, pass `--from` and then the flags that differ:

```bash
vh role admin create support-lead --from support --allow-<permission> ...
```

`--from` copies that role's permissions into the new one as a starting point. Without it, a role starts from `unprivileged`. Once created, the role owns its own permissions: later changes to the role it came from don't reach it. The web console's role form does the same with its **Start from** list.

### Admin permissions

Each permission is named `<area>.<action>`. A role holds a set of them.

::docs-table[Admin permission areas]{kind="generic"}
| Area | Names | What they allow |
| --- | --- | --- |
| Users | `admin.identities.users.view`, `.add`, `.edit`, `.delete`, `.reset-password` | Manage plain accounts. |
| Admin accounts | `admin.identities.admins.view`, `.add`, `.edit`, `.delete`, `.reset-password` | Manage accounts whose role grants admin permissions. |
| Groups | `admin.identities.groups.view`, `.add`, `.edit`, `.delete`, `.add-member`, `.remove-member`, `.view-members` | Manage groups and their members. |
| Admin and vault roles | `admin.roles.admin.*`, `admin.roles.vault.*` with `view`, `add`, `edit`, `delete` | Manage roles. |
| Vaults | `admin.vaults.self.*`, `admin.vaults.admin.*`, `admin.vaults.user.*` with `view`, `view_stats`, `create`, `edit`, `remove` | Manage the vaults of the actor, of admin accounts and of plain accounts. |
| Settings | `admin.settings.<area>.view` and `.edit` for `websocket`, `http`, `database`, `auth`, `logging`, `caching`, `sharing`, `services` | Read or change `config.yaml` settings by area. |
| API keys | `admin.keys.api.self.*`, `.admin.*`, `.user.*` with `view`, `create`, `edit`, `remove`, `export`, `rotate`, `consume` | Manage provider API keys of the actor, of admin accounts and of plain accounts. |
| Encryption keys | `admin.keys.encryption.view`, `.export`, `.rotate` | See key details (never the key material), export it, rotate it. |
| Audit trail | `admin.audits.view` | Read, verify and export the [audit trail](/admin/audit-trail). |
| S3 gateway | `admin.s3_gateway.view`, `.manage_service`, `.manage_credentials`, `.assign_principal`, `.manage_buckets`, `.manage_budgets` | Run the [S3 gateway](/admin/s3-gateway). `assign_principal` assigns a credential to someone else. |
| Health and stats | `admin.stats.view` (flag `--allow-stats-view`), `admin.stats.manage` | `view`: the console's Health area and the server, daemon and system stats behind it. `manage`: acknowledge and silence health findings. |
| Upstream buckets | `admin.upstream.view`, `.configure`, `.provision`, `.protect`, `.unprotect`, `.destroy` | Inspect, configure, create, protect and destroy upstream buckets. |
| Managed storage | `admin.cloud.view`, `.storage`, `.billing` | The server's link to an account and its managed storage. With `.storage`, the web console only requests managed storage for a vault (or for new vaults); the request is approved with `vh cloud storage approve` on the server or from a paired device. |
| Linked servers | `admin.mirror.detach`, `.takeover`, `.offer_opaque`, `.dump_opaque` | Detach a mirrored vault, take over as core when its core is gone, offer a vault to a linked server as an opaque copy (with the right to edit the vault and assign its vault roles), or list the opaque vaults this server holds for other servers and dump their ciphertext from the CLI on this server (**Dump opaque vaults**). |

Built-in `admin`, `auditor`, `platform_operator` and `super_admin` hold `admin.stats.view`. Only `super_admin`
holds `admin.stats.manage`. A vault's own stats don't need either: they follow the vault (its owner, or
`admin.vaults.*.view_stats`).

## Vault Roles

A vault role decides what a user or group may do inside one vault. The built-in roles run from no access to full
control; list them with `vh role vault list`.

::docs-table[Built-in vault roles]{kind="generic"}
| Role | Meant for |
| --- | --- |
| `implicit_deny` | Denies every vault permission. |
| `guest` | Browsing and limited read-only interaction. |
| `reader` | Read-only: browse and download. |
| `contributor` | Add and update content without broader control. |
| `editor` | Fully edit and reorganize content. |
| `manager` | Content, sync and limited role management. |
| `power_user` | Broad filesystem control, sync management and collaborative authority. |
| `full` | Everything: filesystem, sync and role management. |
| `role_manager` | Managing role assignments and access governance. |
| `sync_operator` | Sync operations and configuration. |

```bash
vh permission --type vault
vh role vault create download-only --allow-files-preview --allow-files-download
```

### Vault permissions

::docs-table[Vault permission areas]{kind="generic"}
| Area | Names | What they allow |
| --- | --- | --- |
| Files | `vault.fs.files.preview`, `.upload`, `.download`, `.overwrite`, `.rename`, `.delete`, `.move`, `.copy` | Work with files. `preview` yields server-rendered JPEGs only; `download` yields the original bytes. |
| Folders | `vault.fs.directories.list`, `.upload`, `.download`, `.touch`, `.delete`, `.rename`, `.move`, `.copy` | Browse and change folders (`touch` creates one). |
| Sharing | `vault.fs.files.share.*` and `vault.fs.directories.share.*` with `internal`, `public`, `public_with_val`, `through_server` | Create internal, public and email-validated [share links](/sharing). `through_server` allows sending [gifts through a linked server](/mirroring/gifts-through-a-server), on top of the right to share: the files pass through the other server's memory decrypted, and whoever controls that server could read them; they aren't written to its disk. No built-in vault role includes it, and it can't be set for single paths. |
| Sync settings | `vault.sync.config.view`, `.edit` | Read or change the vault's sync policy. |
| Sync actions | `vault.sync.action.trigger`, `.sign_waiver`, `.resolve_conflicts`, `.read_grants` | Run a sync, sign the upstream-encryption waiver, resolve sync conflicts (each file also needs `overwrite`), manage read grants. |
| Vault roles | `vault.roles.assign`, `.modify`, `.revoke`, `.view`, plus `assign_override`, `modify_override`, `revoke_override`, `view_override` | Manage who holds which role in the vault, and path overrides. |

## Assign Vault Roles

```bash
vh vault role assign archive <role-id> --user alice          # to a user
vh vault role assign archive <role-id> --group operators     # to a group
vh vault role list archive                                   # list assignments
vh vault role unassign archive <role-id> --user alice        # remove one
```

The full options are in [vh vault](/cli/vault#vh-vault-role).

## Path Overrides

Use an override when a user or group needs a different result for a path pattern than their role gives:

```bash
vh vault role override add archive <role-id> --user alice --pattern "/finance/**" --deny-files-download
vh vault role override list archive <role-id> --user alice
vh vault role override remove archive <role-id> <bit-position> --user alice
```

How overrides behave:

- **Hidden means not there.** A file the user may neither preview nor download, or a folder they may not list, is
  left out of listings, those of the [S3 gateway](/s3-gateway/credentials-and-scopes#what-a-key-can-list) included, and
  answered everywhere (console, `vh fs`, downloads, agents) exactly as a path that doesn't exist would be: "not found" when they may list the nearest folder above it that they can see, "permission denied"
  otherwise. The name is still taken: creating something there fails.
- **Folders carry their contents.** Deleting a folder needs Delete on everything in it, and moving or renaming one
  needs Move or Rename on everything in it, including that each entry is visible. If anything inside is protected or
  hidden, the whole change is refused and nothing changes. The refusal says the folder holds something the user may
  not delete or move; it never names the entry.
- **A move can't escape a rule.** Overrides follow paths, so a move or rename that would let the user list, preview or
  download something at its new path that they may not where it is now is refused. Moving into another folder also
  needs what creating each entry there needs, and renaming within a folder needs Rename at the new name of each entry
  too, so nothing lands where it couldn't be renamed back.
- **A copy can't escape a rule either.** A copy needs Copy and Download on everything it copies and what creating it
  there needs, and it is refused if the user could list, preview or download something at the copy that they may not
  where it is now.
- Vault owners, admins and super admins get what their own roles and the global policy give them; overrides on other
  people's roles don't restrict them.

Keep overrides rare. They are powerful but harder to audit than simple role assignments.

## Troubleshooting Access

::docs-table[Access problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| A user can't use the CLI | Not in the `vaulthalla` group, no socket access, or no mapped Vaulthalla account. | Run `id`, `getent group vaulthalla`, `ls -l /run/vaulthalla/cli.sock` and `vh user info <username>`. Map the account with `vh user update <username> --linux-uid <uid>`. |
| A user signs in but sees no vault content | No vault role assignment, or a path override denies it. | `vh vault role list <vault>`, then `vh vault role override list <vault> <role-id> --user <user>`. Check group assignments and overrides before changing broad admin roles. |

See also [Linux Troubleshooting](/linux/troubleshooting) and [macOS Troubleshooting](/macos/troubleshooting) for socket
and service problems.
