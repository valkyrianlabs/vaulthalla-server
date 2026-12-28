---
title: Backup And Recovery
description: Build a Vaulthalla disaster recovery set on Linux or macOS from PostgreSQL, config, state, key protection material, vault keys, internal secrets, and object storage.
order: 260
status: published
tags:
  - backup
  - recovery
  - operations
---

# Backup And Recovery

Backups for Vaulthalla must cover metadata, file bodies, configuration, key protection state, and exported recovery material. A PostgreSQL dump alone is not a complete backup.

This page is about disaster recovery of a whole installation: the database, configuration, state, keys and secrets. To bring back earlier versions of individual files and folders (snapshots, local versioning, S3 provider versioning), see [File Recovery](/vaults/recovery). Those recovery points live on the same host or in the same bucket as the vault, so they are not a backup.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Before You Start

:::callout[No single backup command covers everything]{variant="warning"}
The current operator surfaces expose key and secret export commands, but a full backup still needs database, config, state, and object-storage backups using your normal infrastructure tooling.
:::

## Back Up

Take these backups together, then store them off the host. Dump the database and archive configuration and state:

:::tabs{default="linux"}

:::tab[Linux]{value="linux"}
```bash
sudo -u postgres pg_dump -Fc vaulthalla > vaulthalla-db.dump
# remote PostgreSQL: pg_dump -h <host> -U <user> -Fc vaulthalla > vaulthalla-db.dump

sudo tar -C / -czf vaulthalla-config-state.tgz \
  etc/vaulthalla \
  var/lib/vaulthalla
```

If using `swtpm`, include software TPM state:

```bash
sudo tar -C / -czf vaulthalla-swtpm-state.tgz var/lib/swtpm/vaulthalla
```
:::

:::tab[macOS]{value="macos"}
```bash
sudo -u _vaulthalla /usr/local/libexec/vaulthalla/postgresql/bin/pg_dump \
  -h "/Library/Application Support/Vaulthalla/postgres" -p 36971 -Fc vaulthalla > vaulthalla-db.dump

sudo tar -C "/Library/Application Support" -czf vaulthalla-config-state.tgz \
  Vaulthalla/config.yaml Vaulthalla/state
```

The state archive contains the master keys in plaintext files (the `file` backend). Encrypt it, or store it only where the vault data itself may be stored. Do not archive the `postgres` directory of a running cluster; the dump is the database backup.
:::

:::

Export vault keys ([Secrets And Key Export](/vaults/secrets-and-key-export#export-vault-keys)):

```bash
vh vault keys export all \
  --recipient <gpg-fingerprint> \
  --output vaulthalla-vault-keys.json.gpg
```

Export internal secrets ([Export Internal Secrets](/vaults/secrets-and-key-export#export-internal-secrets)):

```bash
vh secret export all \
  --recipient <gpg-fingerprint> \
  --output vaulthalla-secrets.json.gpg
```

Record the package version:

```bash
vh version > vaulthalla-version.txt
```

## Recovery Set

A practical recovery set includes:

::docs-table[Recovery set]{kind="generic"}
| Item | Linux | macOS | Why it matters |
| --- | --- | --- | --- |
| PostgreSQL database dump | distribution or remote PostgreSQL | the bundled cluster | Users, groups, roles, vault definitions, sync policy, shares, audit state, key records, remote indexes, and metadata. |
| Configuration | `/etc/vaulthalla/config.yaml` | `/Library/Application Support/Vaulthalla/config.yaml` | Runtime ports, auth settings, pricing settings, sharing settings, cache policy, and service configuration. |
| State | `/var/lib/vaulthalla` | `/Library/Application Support/Vaulthalla/state` | Vaulthalla-managed state, local vault bodies, cache/index state, and sealed key material. |
| Key protection | `/var/lib/swtpm/vaulthalla` when `swtpm` is used | this Mac's Secure Enclave (not backed up; the sealed blobs are in the state directory) | Unseals the master keys on the original host. |
| Vault key export | off-host file | off-host file | Portable recovery material for encrypted vault content. |
| Recovery kit | offline, on your own computer | offline, on your own computer | Unwraps an S3 vault's recovery envelopes and pins its attestation keys, so the vault can be rebuilt from its bucket ([Recovery Recipients](/vaults/secrets-and-key-export#recovery-recipients)). Not on the server, and not in the bucket. |
| Internal secret export | off-host file | off-host file | Database and JWT secrets managed by Vaulthalla. |
| S3/R2 bucket data | your provider | your provider | Remote object bodies for S3-compatible vaults (and, with provider versioning, their object versions). |
| Package version record | `vh version` output | `vh version` output | Helps restore with the same or compatible schema and runtime behavior. |

## Local Vault Backup

For local vaults, the file bodies live in Vaulthalla-managed local state. Back up `/var/lib/vaulthalla` consistently with the PostgreSQL dump. Local snapshots and local versions are stored encrypted in `/var/lib/vaulthalla/.vh-recovery` (macOS: `state/.vh-recovery`) and indexed in the database, so they are only usable when both come from the same point in time. If the system is active during backup, use snapshots or a maintenance window so the database and file bodies represent a coherent point in time.

## S3/R2 Vault Backup

For S3/R2 vaults, back up the bucket according to your provider's tooling. If upstream encryption is enabled, the remote object bodies still require Vaulthalla keys to decrypt.

What else you need depends on the vault's layout (`vh vault info`):

::docs-table[S3/R2 vault backup by layout]{kind="generic"}
| Vault | A bucket plus | Restore |
| --- | --- | --- |
| Opaque storage (`opaque_v1`, every new encrypting S3/R2 vault) | Your recovery kit (or a current key export). The bucket holds the encrypted manifest, so names, folders, trash, provider versions and snapshot records come back with it. | If the server, its database and its TPM are gone: `vh vault recover` on a new server ([Restore A Vault From Its Bucket](/vaults/secrets-and-key-export#restore-a-vault-from-its-bucket)). Users, shares, roles and other settings are not in the bucket: they come from the database backup. |
| Earlier layout (`path_v0`) | PostgreSQL metadata, vault key exports, internal secrets and configuration. | Restore the database first, then import the keys ([Restore Vault Keys](/vaults/secrets-and-key-export#restore-vault-keys)). A bucket and a kit are not enough until the vault is migrated to opaque storage (`vh vault migrate-layout`). |

Enroll a recovery recipient on every opaque vault, pin it in your kit and keep the kit offline. A vault without a
recipient or a current export is reported as degraded. Refresh the kit after a restore, and after anything you can't
afford to lose to a rollback of the bucket. Keep the database backup, internal secrets and configuration as well: the
bucket restores the vault's files and names, not the installation around it.

:::callout[Migrating a vault to opaque storage]{variant="info"}
During a layout migration ([Migrating A Vault To Opaque Storage](/vaults/encryption#migrating-a-vault-to-opaque-storage))
every byte stays recoverable: until the cutover the vault is still `path_v0` and its database and key exports restore
it as before, and after it the old path-named objects stay in the bucket for the waiting period while the opaque
copies are already in place. Take a database backup and a key export (or enroll a recovery recipient) before you
start; the migration refuses to start without recovery material that doesn't depend on this server. Delete nothing in
the bucket by hand: the cleanup deletes exactly the versions the migration copied and verified.
:::

## Hardware TPM Recovery

Hardware TPM-sealed material is tied to the original TPM context. For host replacement, exported vault keys and internal secrets are the portable recovery material.

:::steps

### Restore the database

Restore the database on the new host (see [Restore Outline](#restore-outline)).

### Deal with the internal secrets only the old host master opened

See [A Lost Host Master](/vaults/secrets-and-key-export#a-lost-host-master). Put the MFA keys back from their exports with `vh secret set mfa-seal` and `vh secret set mfa-pepper` (no one enrolls TOTP again), or give them up. The share-link pepper is always given up.

### Import the vault keys

`vh vault keys import` re-seals each vault's keys under the new host's TPM (see [Restore Vault Keys](/vaults/secrets-and-key-export#restore-vault-keys)).

:::

The exports' attestations stay valid on the new host: they are checked against public keys kept in the restored database, so take exports from a current Vaulthalla (older exports carry none and can only be salvaged). Plan migration and restore testing before a hardware failure.

## Software TPM Recovery

When using `swtpm`, restoring `/var/lib/swtpm/vaulthalla` can preserve the software TPM context. Protect this directory like key material. Restoring it to a different host should be treated as a sensitive security event.

## macOS Key Recovery

On macOS the master keys are sealed with the Mac's Secure Enclave. Restoring the state archive to the **same** Mac, on the same macOS installation, brings them back: the daemon opens them on its next start under launchd.

On **another Mac**, or after macOS was erased and reinstalled, the sealed blobs (`state/.sealed_*.blob`) can't be opened, and the daemon stops at startup with an error saying so. Recover with the exports instead:

:::steps

### Remove the old blobs

After restoring the state directory, remove the old blobs: `sudo sh -c 'rm -rf "/Library/Application Support/Vaulthalla/state"/.sealed_*.blob'` (the state directory is private to `_vaulthalla`, so the pattern has to expand as root).

### Hand the database password to the daemon

Write it to `/Library/Application Support/Vaulthalla/run/db_password` (owner `_vaulthalla`, mode `0600`). The daemon seals it on its next start.

### Start the daemon

Run `sudo /usr/local/lib/vaulthalla/vaulthalla-provision --apply`. It creates new master keys in this Mac's Secure Enclave. A restored database holds internal secrets (MFA keys, the share-link pepper) that only the old Mac's master opens, so the daemon refuses to start until you remove them explicitly ([A Lost Host Master](/vaults/secrets-and-key-export#a-lost-host-master)); once it runs, import the MFA keys from their exports (`vh secret set mfa-seal`, `vh secret set mfa-pepper --code <a recovery code of yours>`) so TOTP and recovery codes keep working, or let users enroll again.

### Import keys and secrets

Import the vault keys (`vh vault keys import`, see [Restore Vault Keys](/vaults/secrets-and-key-export#restore-vault-keys)) and set the JWT secret from the internal secret export (`vh secret set jwt-secret`).

:::

Copying sealed blobs between Macs never works; only the exports move keys between machines. Installs that still use the `file` backend (where the Secure Enclave can't be used, or a development build) keep plaintext key files in the state directory, so there the state archive is itself key material: protect it like a key export.

## Restore Outline

Use this as a cautious outline, not a blind script.

:::steps

### Install and stop

Install the same Vaulthalla version where possible, then stop Vaulthalla services.

### Restore files

Restore the configuration and state directories listed in the [Recovery Set](#recovery-set) for your platform. On Linux, restore `/var/lib/swtpm/vaulthalla` too if the backup used software TPM.

### Restore PostgreSQL

Restore PostgreSQL from the dump. Reseed or verify the database password secret if the database connection changed.

### Pause the buckets

If the server has S3/R2 vaults and files were changed after the backup was made, the buckets are newer than the database you just restored. The server notices and takes the newer files in. If you go back to release 1.43 or older, set the buckets to read-only **before you start the services**, or its first sync can delete or overwrite them: see [Buckets That Have Moved On](#buckets-that-have-moved-on).

### Start and check

Start services, then run `vh status` and `vh vault keys status all`. A vault whose key shows as unavailable (the TPM or master key wasn't restored with it, or the database predates a key rotation) doesn't start, and `vh status` lists it; it needs its keys back: `vh vault keys import <vault> --file <export>`. Run `vh vault sync info <vault>` for S3/R2 vaults.

### Test access

Test read access to a known file in each vault.

### Check share links

Open one existing share link. Share links are verified with a key sealed under the master key, like the vault keys, so they keep working only when the master key was restored too. If links fail with "share token pepper unavailable" in the log and the master key can't be recovered, start over deliberately: remove the sealed pepper and restart, which makes every existing link invalid, then create or rotate the links you still need:

```bash
sudo -u postgres psql vaulthalla -c "DELETE FROM internal_secrets WHERE key = 'share.token.pepper.sealed.v1'"
```

Vaulthalla never replaces this key on its own.

:::

Example service boundary:

:::tabs{default="linux"}

:::tab[Linux]{value="linux"}
```bash
sudo systemctl stop vaulthalla.service vaulthalla-web.service
sudo systemctl start vaulthalla.service vaulthalla-web.service
```
:::

:::tab[macOS]{value="macos"}
```bash
sudo launchctl bootout system/sh.vaulthalla.web
sudo launchctl bootout system/sh.vaulthalla.server
# restore files and the database here (PostgreSQL keeps running for pg_restore)
sudo /usr/local/lib/vaulthalla/vaulthalla-provision --apply
```

`vaulthalla-provision --apply` loads the daemons again and checks ownership and modes of the restored directories.
:::

:::

## Buckets That Have Moved On

A backup brings back the database, not the buckets. Whatever reached an S3/R2 bucket after the backup was made is still there, and the restored server doesn't know about it. It notices at the first sync: files it had uploaded since the backup come in, and files it had deleted since go to the [trash](/vaults/trash) here. In a bucket with readable names a deleted file stays until its time in the trash is over: one that was still waiting there comes back. In vaults with [opaque storage](/vaults/encryption) it may ask one question first.

To go back to an older release, restore a backup made on it. Installing the older package over a newer server is not enough: the
older release leaves vaults closed whose settings it doesn't know (1.43 and older: every S3/R2 vault whose conflict setting is `auto`).
Their files stay where they are.

:::callout[Release 1.43 and older don't notice]{variant="danger"}
If you go back to such a release with a backup, its first sync works against vaults whose files keep their own names in the bucket. With `mirror` and `keep_local` it deletes files that were added after the backup, and with `keep_local` under any type it overwrites files that were changed after it. Only provider versioning can bring those back. Set every bucket to read-only before you start the server.
:::

:::steps

### Set every bucket to read-only before the start

With PostgreSQL running and the Vaulthalla services still stopped:

```bash
sudo -u postgres psql vaulthalla -c "INSERT INTO vault_remote_access (vault_id, remote_id, access, reason, set_by) SELECT vault_id, id, 'read_only', 'restored from a backup', 'system:restore' FROM vault_remote ON CONFLICT (remote_id) DO UPDATE SET access = excluded.access, reason = excluded.reason, set_by = excluded.set_by, set_at = now()"
```

If this ends with `relation "vault_remote" does not exist`, the backup was made by an older release, before a vault could have several buckets. Use this one instead; the first start carries the setting over:

```bash
sudo -u postgres psql vaulthalla -c "INSERT INTO vault_remote_access (vault_id, access, reason, set_by) SELECT vault_id, 'read_only', 'restored from a backup', 'system:restore' FROM s3 ON CONFLICT (vault_id) DO UPDATE SET access = excluded.access, reason = excluded.reason, set_by = excluded.set_by, set_at = now()"
```

Then start the services. Files open as usual, nothing is written to a bucket, and local changes wait. The current release doesn't need this step, but it lets you look around before anything syncs.

### Files with readable names: give the buckets back

```bash
vh vault remote access <vault> --set full
```

```bash
vh vault sync <vault>
```

The newer files come in, also with `keep_local`. A file that you changed here since the restore and that is newer in the bucket too goes by the vault's [conflict setting](/vaults/sync#conflict-setting).

On release 1.43 and older, change type and conflict setting for this one sync, so that nothing is deleted from the bucket and a file changed on both sides waits for you. Note the old values first (`vh vault sync info <vault>`), and set them back afterwards:

```bash
vh vault sync set <vault> --sync-strategy cache --on-sync-conflict ask
```

There, a file that was deleted after the backup comes back, because the restored server still has it. Settle open conflicts with `vh sync resolve --list` and `vh sync resolve`.

### Encrypted vaults: one answer at most

Vaults with [opaque storage](/vaults/encryption) notice by themselves that their bucket is newer. Give them their buckets back:

```bash
vh vault remote access <vault> --set full
```

Restored on the same machine, the server usually finds proof that it published the newer state itself: a small list beside its logs (`/var/log/vaulthalla/published-roots`, on macOS `/Library/Logs/Vaulthalla/published-roots`), which isn't part of the backup and shouldn't be restored with it. The next sync then takes the state in without asking.

On new hardware there is no such list, and a second server that still runs with a copy of the database would look the same. The server then writes nothing to those buckets and asks once for all of them, in the console under **Health › Storage** or here:

```bash
vh vault remote catch-up all
```

It shows what would change in each vault. Make sure that the old machine and every copy of it are switched off, then take it all in:

```bash
vh vault remote catch-up all --confirm all
```

Either way, files added or changed after the backup come in, and files deleted after it go to the trash here. What you changed on the server since the restore is kept and uploaded; a file changed on both sides waits as a conflict. If the vault's key was rotated after the backup, the server says that it lacks the new one: import it (`vh vault keys import <vault> --file <export>`), and it goes on from there.

:::

:::callout[Never run two servers from one backup]{variant="warning"}
A second server with a copy of the database looks exactly like a restored one at first. Encrypted vaults notice it once their bucket changes although this server wrote nothing: they stay paused, say that another server is writing, and take the bucket's state in only after you have switched the other one off and said so with `--other-server-off`. Vaults whose files have readable names in the bucket have no such check.
:::

## Preserved Database Reinstall

On Linux, if the package was removed but the database was preserved, reseed the runtime database password file before restart when needed:

```bash
sudo install -d -m 0755 /run/vaulthalla
sudo install -m 0600 -o vaulthalla -g vaulthalla /path/to/db_password /run/vaulthalla/db_password
sudo systemctl restart vaulthalla
```

## Test Restores

Run restore drills. A backup is not proven until an operator has restored:

- Database metadata.
- At least one local vault file.
- At least one S3/R2 vault file.
- An encrypted upstream object.
- For opaque S3/R2 vaults, a drill with `vh vault recover --dry-run` against the bucket and your kit, then a real restore into a scratch server, and a check that the key versions are proven rather than salvaged.
- A user, group, role, and share record.
- Cost-control policy state.

Document the exact Vaulthalla version, package source, database version, host TPM mode, and GPG recipient used for each recovery set.

:::related
- [File Recovery](/vaults/recovery) Bring back earlier versions of files and folders.
- [Secrets And Key Export](/vaults/secrets-and-key-export) Vault key export, recovery kit and key restore.
- [Vault Read Grants](/vaults/read-grants) Read-only credentials for an external backup tool.
- [Deleting And Restoring Vaults](/vaults/deleting-vaults) The retention window after a vault delete.
:::
