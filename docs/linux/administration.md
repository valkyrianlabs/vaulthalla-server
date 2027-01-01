---
title: Administer On Linux
navTitle: Administration
description: Run the Linux service day to day - systemd units, logs, CLI access through the vaulthalla group and the admin UID binding, and the lifecycle commands.
order: 42
status: published
tags:
  - linux
  - operations
  - systemd
  - cli
---

# Administer On Linux

On Linux, Vaulthalla runs as systemd units under the `vaulthalla` system user, and operators work from their own Linux accounts. This page covers the units and logs, CLI access, and the privileged lifecycle commands that manage PostgreSQL and nginx. To restart the daemon, run `sudo systemctl restart vaulthalla.service`; to follow its log, run `journalctl -fu vaulthalla.service`.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Services

```bash
systemctl status vaulthalla.service vaulthalla-web.service
sudo systemctl restart vaulthalla.service
journalctl -fu vaulthalla.service
journalctl -fu vaulthalla-web.service
```

::docs-table[Linux units]{kind="generic"}
| Unit | Notes |
| --- | --- |
| `vaulthalla.service` | The daemon. Owns `/run/vaulthalla/cli.sock` and re-creates it within about a second if it disappears. It stops retrying after 10 failed starts within 10 minutes; after fixing the cause, run `sudo systemctl reset-failed vaulthalla` (the `vh setup` commands do this for you). |
| `vaulthalla-web.service` | The web console on `127.0.0.1:36968`. |
| `vaulthalla-swtpm.service` | The software TPM on hosts without a hardware TPM; its state is in `/var/lib/swtpm/vaulthalla`, and it serves the daemon on the Unix socket `/run/vaulthalla-swtpm/swtpm.sock` (no network port). |

Releases up to 1.6.6 also shipped `vaulthalla-cli.socket` and `vaulthalla-cli.service`. Upgrades stop and remove them, because the socket unit could hold the socket path and make `vh` hang. If either still shows as active, run `sudo systemctl disable --now vaulthalla-cli.socket vaulthalla-cli.service`, then `sudo systemctl restart vaulthalla`.

Package install and upgrade steps are logged to `/var/log/vaulthalla-package.log`. If a service won't start, see [Linux Troubleshooting](/linux/troubleshooting#start-with-status).

## CLI Access

The CLI talks to `/run/vaulthalla/cli.sock`. Non-root users must be in the `vaulthalla` group and mapped to a Vaulthalla user by Linux UID.

To make your own account the CLI operator:

:::steps

### Add it to the group

The interactive installer can do this for you. To do it manually:

```bash
sudo usermod -aG vaulthalla <linux-user>
newgrp vaulthalla        # or log out and back in
id
getent group vaulthalla
```

`id` and `getent` should list the account in the `vaulthalla` group.

### Bind it to the admin account

See [The Admin UID Binding](#the-admin-uid-binding).

```bash
vh setup assign-admin
```

### Check it

```bash
vh status
```

If it still reports a socket or permission error, see [CLI Cannot Connect](/linux/troubleshooting#cli-cannot-connect).

:::

### The Admin UID Binding

The built-in `admin` account is bound to the Linux UID of the operator who claims it. Run `vh setup assign-admin` as the Linux account that should operate Vaulthalla. It binds `admin` to that UID when it is still unbound, reports when it is already bound to the same UID, and refuses to rebind to a different one. That account is also the only one that can change the web console password of `admin` with `vh setup set-super-admin-password`.

:::callout[The first non-root CLI user can become the CLI owner]{variant="warning"}
If setup is skipped and `admin` is still unbound, the first eligible non-root user (UID 1000 or above) that reaches the CLI socket claims it. Choose the operator intentionally during install, or run `vh setup assign-admin` as the intended user right away.
:::

### More Operators

```bash
sudo usermod -aG vaulthalla alice
vh user create alice --role unprivileged --linux-uid "$(id -u alice)"
```

Then grant roles on the vaults they should reach: see [Users, Groups And Roles](/admin/users-groups-roles).

## Lifecycle Commands

These change host services or privileged configuration and must run with `sudo`:

::docs-table[Lifecycle commands]{kind="generic"}
| Command | What it does |
| --- | --- |
| `sudo vh setup db` | Bootstraps the local PostgreSQL role and database. Reports success only after `vaulthalla.service` stays running and has consumed the password handoff. |
| `sudo vh setup db --adopt` | Keeps an existing database that has no sealed credential. |
| `sudo vh setup db --overwrite` | Drops that database and starts fresh. |
| `sudo vh setup remote-db --host <host> --port 5432 --user <user> --database <name> --password-file <path>` | Points Vaulthalla at a remote PostgreSQL. |
| `sudo vh setup nginx --domain vault.example.com --certbot` | Writes the managed nginx site and obtains a certificate. |
| `sudo vh teardown nginx` | Removes the managed nginx site. |
| `sudo vh teardown db` | Tears down the local database. |

Details: [Install On Linux](/linux/installation#local-postgresql-bootstrap) for the database and [Serve Vaulthalla With nginx](/https/nginx) for nginx.

For unattended automation, set `VAULTHALLA_NONINTERACTIVE=1` (with `sudo -E`), or pass `--non-interactive` or `--yes` where a command supports it. A command that needs a [secret](/cli#secrets) then reads it from standard input.

## Health Checks

```bash
vh status
ls -l /run/vaulthalla/cli.sock
mount | grep vaulthalla
```

`vh status` exits `0` when healthy, `1` when degraded and `2` when critical, so it works in monitoring scripts. See [CLI Guide](/cli#exit-codes). For what the console's health findings mean, see [Server Health](/admin/health).

## Configuration

`/etc/vaulthalla/config.yaml` is the runtime configuration. The package copies it from `/usr/share/vaulthalla/config/config.yaml` only when it is missing, and upgrades never overwrite it. Restart the daemon after editing it. Every key is in [Configuration](/reference/configuration).

## Isolated Development Instance

Contributors can install a development build beside the packaged service with `make dev`: `/opt/vaulthalla-dev`, `vaulthalla-dev*.service`, the `vaulthalla-dev` account and database, a mount at `/mnt/vh_dev`, ports +100 and a `vh-dev` CLI, so it never touches the production install. See [Development Setup](/contributors/development-setup#preferred-dev-workflow).

:::related
- [Install On Linux](/linux/installation) Install, upgrade and remove the package.
- [Linux Troubleshooting](/linux/troubleshooting) Diagnose services, database, TPM, nginx and FUSE.
- [Users, Groups And Roles](/admin/users-groups-roles) Grant vault roles to more operators.
- [Configuration](/reference/configuration) Every key in `config.yaml`.
:::
