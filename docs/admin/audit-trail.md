---
title: Audit Trail
description: The tamper-evident record of who did what in Vaulthalla, how it is protected, and how to review, verify, export and forward it.
order: 7
status: published
tags:
  - admin
  - audit
  - security
  - compliance
---

# Audit Trail

Vaulthalla records security-relevant actions in a tamper-evident audit trail. Every event is stored in the database as a link in a hash chain, the server signs the end of the chain at regular intervals, and the same lines go to `audit.log` and, optionally, to syslog.

## Quick answer

Reading the trail needs `admin.audits.view` (super admins have it). From the CLI:

```bash
vh audit list --action auth. --since 2026-11-01   # review events by action prefix
vh audit verify                                   # check the whole retained trail
vh audit export --since 2026-01-01 > audit-2026.ndjson
```

In the web console it is **System › Audit trail**. [Review And Verify](#review-and-verify) has the details;
[Retention And Forwarding](#retention-and-forwarding) says how long events are kept.

:::toc[On this page]{depth="2" theme="compact"}
:::

## What Is Recorded

::docs-table[Recorded areas]{kind="generic"}
| Area | Events |
| --- | --- |
| Sign-in | Successful and refused sign-ins (with the reason and client address), sign-outs, idle sign-outs, password changes and resets |
| Multi-factor sign-in | Second-factor challenges and results, delays after repeated failures (`auth.mfa.lockout`), factors enrolled, renamed, suspended and removed (flagged when enrolled during a recovery), recovery codes made, saved and used, recovery-code sign-ins (`auth.mfa.recovery.signin`, with the sessions signed out and device key backups paused), MFA resets and requirements by an administrator or `vh` (`auth.mfa.admin.reset`, `.require`, with the channel and reason), policy changes (`auth.mfa.policy.change`), step-ups granted, failed and required (refusals during a recovery cooldown say so) |
| Access control | Admin and vault role changes, role assignments, permission overrides, group changes and membership |
| Files | Folder creation, deletes, renames, moves and copies from the console; downloads, previews and uploads over HTTP; `vh fs get` and `vh fs put` |
| S3 gateway | Credential creation, revocation, scope, vault, role and override changes |
| Keys and vaults | Key export, import and rotation, vault deletion and restore, recovery actions |
| Fixes | Each [fix](/admin/automatic-fixes) the server applied by itself (`system:fixes`) or a person applied (`diag.fix.apply`), and what became of it (`diag.fix.outcome`), with the rule and the vault |
| Settings | Every change of a server setting, whether it was made in the console, with `vh` or in Vaulthalla Desktop, and every refused one. [Settings Changes](#settings-changes) has the details |
| Vault settings | Every change of a vault's settings and every refused one, with the vault. [Vault Settings](#vault-settings) has the details |
| The trail itself | Viewing, verifying and exporting the trail, retention purges, and gaps |

Files and folders are named by their entry id, never by name or path. A file name can itself be sensitive (see the `logging.file_paths` setting in [Configuration](/reference/configuration)).

### Settings Changes

Each changed setting of `config.yaml` is recorded once, by its name there and in words:
`cooper changed device_server.remote from off to on`. Several changes in one section are one event. Saving without a change records
nothing.

::docs-table[Actions of settings changes]{kind="generic"}
| Action | What it is for |
| --- | --- |
| `ops.config` | Every section and setting without an action below |
| `auth.mfa.policy.change` | Who needs a second factor, the two passkey rules for administrators and the passkey domain, with what was weakened |
| `email.settings.change` | The email settings and the credentials email is sent with, with what happened to the security recipients |
| `trash.server.set` | How long the server's trash keeps files, and its limits |
| `secrets.set` | `vh secrets set`: the secret by its name, such as `jwt-secret`, and never its value. The two second-factor keys have `secrets.mfa_key.import` |
| `setup.guide.change` | Answers saved in the setup guide, with the questions. An answer about the second factor has both events |

- `channel` in an event's details says where the change was made: `web` is the console, `host` is `vh` on the server, `device` is
  Vaulthalla Desktop (with the paired device) and `agent` is an AI app.
- `effect` is `now`, or `after_restart` for a setting the server reads only when it starts. The message says so too. `failed` marks an
  extra event: the setting is saved, but what it is for could not be started, such as a port that is taken.
- A credential or an email address never appears. The event says that it was set, changed or cleared. A password inside an address such as
  `https://name:password@host` is left out as well.
- A refused change has the outcome `denied` or `failure` and names the settings, not the values. A change that waits for a confirmation or
  a [step-up](/admin/mfa) isn't refused yet: the step-up has an event of its own.
- Setting something to what it is already records nothing: `vh s3-gateway enable` while the gateway is on starts it again and leaves no event.
- A change that is saved and can't take effect, such as a device port that another program holds, has a second event with the outcome `failure`.
- `config.yaml` edited by hand is not recorded, except for `trash`, which the server reads again while it runs.

### Vault Settings

A save of a vault's settings is one event that names the vault and each setting that changed:
`cooper changed vault 'Photos' (4): quota from 10GB to 20GB, sync.interval from 5m to 15m`. Saving without a change records nothing.

::docs-table[Actions of vault settings]{kind="generic"}
| Action | What it is for |
| --- | --- |
| `vault.settings.change` | Name, description, quota, owner, slug, mount name, sync settings and request budget, bucket, API key, storage tier, encryption of the bucket and the local limit |
| `trash.keep.set` | How long the vault's trash keeps files, and its size limit |
| `vault.recovery.set` | Recovery mode, local versions and their limits, cost alert, and how long the provider keeps old versions |
| `vault.identity.set` | The identity check |
| `vault.remote.set` | One bucket of several: paused or in use, read order and storage tier |

- An API key is named by its number. Its credentials never appear.
- A change of an API key itself (access key, secret, sign-in, endpoint, region or provider) is `api_key.update`. It says which of them
  changed, never to what.
- `channel` and `effect` say the same as above, and so do refused changes.
- Events from before this had `vault.local_limit.set` for the local limit.

## How It Is Protected

- **Hash chain.** Each event's SHA-256 hash covers all of its fields and the hash of the event before it. Changing, inserting, reordering or deleting an event breaks every hash after it.
- **Append-only table.** The database refuses updates and deletes on the audit tables. The one exception is the retention purge, which first records where the remaining chain starts.
- **Signed heads.** Every `auditing.trail.head_interval_minutes` (15 by default), and at shutdown, the server signs the newest event's hash with its Ed25519 attestation key. A signed head shows when events were removed from the end of the chain, which a hash chain alone cannot show.
- **Copies outside the database.** Each signed head is also written to `audit.log` and, when enabled, to syslog. Forward syslog to another system, such as a SIEM, so that someone who controls this server cannot rewrite every copy.

:::callout[What this does not prevent]{variant="warning"}
Anyone with database owner rights or root on the server can disable the trigger and rewrite the chain, or stop the daemon from recording at all. The trail makes such tampering **detectable**, by verification and by comparison with forwarded copies. It does not make tampering impossible. Forward events off the host if you need evidence that survives a compromised server.
:::

Writes never block a request. Events go into an in-memory queue that a background service writes in batches. While the database is unreachable, events wait in the queue and in `audit.log`. If the queue overflows, the oldest events are dropped and an `audit.gap` event records how many. Verification then shows the gap instead of a silently shorter history.

## Review And Verify

Reading the trail needs the **view audits** admin permission (`admin.audits.view`). Super admins have it. Every view, verification and export is itself recorded. The Health pages and `vh health events`, which show changed settings among other events, leave none.

:::tabs{default="console"}

:::tab[Console]{value="console"}
Open **System › Audit trail**. Filter by action prefix (`auth.`, `rbac.`, `fs.`, `s3.`) or outcome. **Verify chain** checks the whole retained trail. **Export** downloads it as NDJSON.
:::

:::tab[CLI]{value="cli"}
```bash
vh audit list --action auth. --since 2026-11-01
vh audit verify
vh audit export --since 2026-01-01 > audit-2026.ndjson
```
`vh audit verify` exits with status 1 when the trail fails verification, and names the first bad event.
:::

:::

### Reconstruct an MFA recovery

Every recovery path can be followed from the trail alone. `vh audit list --action auth.mfa.` (add `keys.backup.` for the
device side) shows, in order:

- **A recovery-code sign-in:** `auth.mfa.challenge`, `auth.mfa.recovery.use` (the batch and the codes left),
  `auth.login.success`, `auth.mfa.verify` (method `recovery_code`), one `keys.backup.grant.revoke` per paired device,
  `auth.mfa.recovery.signin` (sessions signed out, grants revoked, the cooldown's end), then any refusals during the
  cooldown (`auth.stepup.required`, denied, reason `recovery_cooldown`), the replacement factor
  (`auth.mfa.factor.enroll` with `during_recovery: true`) and the new codes (`auth.mfa.recovery.generate`,
  `.acknowledge`).
- **An administrator's or `vh` reset:** one `auth.mfa.factor.remove` per disabled factor and one
  `keys.backup.grant.revoke` per device (the administrator or CLI user as actor, the account as `target_id` /
  `user_id`), `auth.mfa.admin.reset` (channel `admin_reset` or `cli_reset`, the reason, the counts), then the
  account's guided enrollment at its next sign-in. Refused resets are recorded too (outcome `denied`).

Run `vh audit verify` afterwards: it proves nothing in between was changed or removed.

A verification reports how many events it checked, the first event that fails (if any) and why, how many signed heads are valid, and how many events came after the newest signed head. Those events get signed at the next interval.

## Verify An Export Offline

An export (`vh-audit-export-v1`) contains every event with its hashes, plus the signed heads that cover them. You can check it on any machine, without Vaulthalla:

```bash
python3 tools/audit/verify_export.py audit-2026.ndjson --public-key <hex>
```

`--public-key` takes the server's attestation public key, and can be repeated for retired keys. With it, the script also checks the head signatures, which needs the Python `cryptography` package. Without it, the script checks the hashes only.

## Retention And Forwarding

```yaml
auditing:
  trail:
    retention_days: 2190         # six years; minimum 30
    head_interval_minutes: 15    # 1..1440
    syslog: false                # also send audit events to the local syslog
    syslog_facility: authpriv    # auth | authpriv | local0..local7
```

::docs-table[auditing.trail]{kind="fields"}
| Key | Type | Default | Summary |
| --- | --- | --- | --- |
| `retention_days` | `integer` | `2190` | Days to keep events (six years). Minimum 30. |
| `head_interval_minutes` | `integer` | `15` | How often the server signs the newest event's hash. Range 1 to 1440. |
| `syslog` | `boolean` | `false` | Also send audit events to the local syslog. |
| `syslog_facility` | `string` | `authpriv` | Syslog facility: `auth`, `authpriv` or `local0` to `local7`. |

The daemon purges events older than `retention_days` once a day. It always keeps the newest signed head and the events after it. The default of six years matches the HIPAA documentation retention period (45 CFR 164.316(b)(2)). Shorten it only if your own policy allows.

With `syslog: true`, each audit line goes to the local syslog as `vaulthalla-audit`, and journald or rsyslog can forward it. `auditing.audit_log` keeps controlling the rotation of `audit.log` itself.

:::related
- [Multi-Factor Sign-In](/admin/mfa) The events an MFA recovery leaves behind.
- [Paired Devices](/admin/devices#approvals-and-key-backup-grants) Approval and key-backup events (`device.approval.`, `keys.backup.`).
- [Configuration](/reference/configuration#audit-trail) The `auditing` settings.
:::
