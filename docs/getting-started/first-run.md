---
title: First Run
description: After installing on Linux or macOS - confirm CLI access, sign in, secure the admin account, serve HTTPS, create a vault and set up recovery.
order: 20
status: published
tags:
  - setup
  - cli
  - admin
---

# First Run

After installation, six steps turn a fresh install into one you can rely on: confirm that `vh` works from your account, sign in and change the built-in `admin` password, put the console behind HTTPS, go through the setup guide, create a vault, and set up recovery material before important data goes in.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Checklist

:::steps

### Confirm that vh works

Run it from your own account, not with `sudo`:

```bash
vh status
```

`vh status` exits `0` when the service is healthy, `1` when degraded and `2` when critical. On macOS the installing user is already enrolled, so this works right away. On Linux it works if the installer enrolled you.

If `vh` reports a permission or socket error, see [Give Your Account CLI Access](#give-your-account-cli-access), then [Linux Troubleshooting](/linux/troubleshooting#cli-cannot-connect) or [macOS Troubleshooting](/macos/troubleshooting#vh-says-permission-denied).

### Sign in as admin

Each install generates its own `admin` password and keeps a plaintext copy readable only by root. Read it, then open the console:

```bash
sudo cat /var/lib/vaulthalla/super_admin_initial_password                                 # Linux
sudo cat "/Library/Application Support/Vaulthalla/state/super_admin_initial_password"     # macOS
open http://127.0.0.1:36968                                                               # macOS only
```

On Linux, open `https://<host>/`. The package set up the nginx site for it. Your browser warns about the host's local certificate the first time: compare it with the SHA-256 fingerprint `sudo vh setup nginx` prints, then accept it (see [The Local Certificate](/https/nginx#the-local-certificate)).

On macOS without HTTPS, the console answers only on the Mac itself.

Sign in as `admin` with the password from the file. More about signing in and the console's areas: [Web Console](/getting-started/web-console#first-login).

### Change the admin password

From the account bound to `admin`, without `sudo`:

```bash
vh setup set-super-admin-password
```

The command asks for the new password and removes the plaintext copy. Until you change the password or delete the file, the console shows the super admin a warning. Changing it in the console works too.

### Serve the console over HTTPS

Linux: [nginx](/https/nginx), through `sudo vh setup nginx`. macOS: [Caddy](/https/caddy), through `sudo vh setup caddy`. For a private network name or a public domain, see [HTTPS And Reverse Proxies](/https).

### Go through the setup guide

The console opens it by itself the first time. It asks about the settings a new server's owner should decide, and says what is recommended: [Setup Guide](/getting-started/web-console#setup-guide).

### Create a vault and export its keys

Create a [local vault](/vaults/local-vaults) or an [S3/R2 vault](/vaults/s3-r2-vaults) (an S3/R2 vault needs an API key first). Then export keys and plan backups: [Backup And Recovery](/vaults/backup-and-recovery).

:::

## Give Your Account CLI Access

`vh` talks to the daemon over a local socket that only members of the service's group can open, and maps each caller to a Vaulthalla user by uid. Day-to-day commands (`vh vault`, `vh user`, `vh api-key`, `vh vault sync`) need no `sudo`. Only lifecycle commands do: [CLI Guide](/cli#lifecycle-commands).

::docs-table[CLI access on each platform]{kind="generic"}
| Item | Linux | macOS |
| --- | --- | --- |
| Socket | `/run/vaulthalla/cli.sock` | `/Library/Application Support/Vaulthalla/run/cli.sock` |
| Group | `vaulthalla` | `_vaulthalla` |
| Who is enrolled | The user chosen at install (the interactive installer asks, or `--assign-user`) | The installing user, bound to `admin` |
| More users | [CLI Access on Linux](/linux/administration#cli-access) | [CLI Access on macOS](/macos/administration#cli-access) |

On Linux, if the installer didn't enroll you:

```bash
sudo usermod -aG vaulthalla "$USER"
newgrp vaulthalla
vh setup assign-admin
```

`vh setup assign-admin` binds `admin` to your Linux UID when it is still unbound. Until someone claims it, the first non-root user to reach the socket can.

## Database

On macOS there is nothing to do: the package runs its own PostgreSQL 16 cluster, private to Vaulthalla, and set it up at install time. See [The Bundled Database](/macos/administration#the-bundled-database).

On Linux, the package bootstraps a local PostgreSQL database when one is installed and healthy. If you skipped it (`VH_SKIP_DB_BOOTSTRAP=1`) or use a remote database:

```bash
sudo vh setup db
sudo vh setup remote-db --host db.example.com --port 5432 --user vaulthalla \
  --database vaulthalla --password-file /root/vaulthalla-db-password
```

See [Local PostgreSQL Bootstrap](/linux/installation#local-postgresql-bootstrap).

:::related
- [Create a local vault](/vaults/local-vaults) Add storage on this host.
- [Create an S3/R2 vault](/vaults/s3-r2-vaults) Sync with a bucket.
- [Share files](/sharing) Links for people without accounts.
- [Users, groups and roles](/admin/users-groups-roles) Add people and decide what they can reach.
- [Backup and recovery](/vaults/backup-and-recovery) Export vault keys before important data goes in.
- [Filesystem access](/vaults/filesystem-access) On Linux, browse vaults through the FUSE mount.
:::
