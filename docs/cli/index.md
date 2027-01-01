---
title: CLI Guide
navTitle: CLI
description: Use the Vaulthalla CLI for setup, status, users, roles, vaults, API keys, sync, secrets, pricing budgets, and diagnostics.
order: 100
status: published
tags:
  - cli
  - operator
---

# CLI Guide

The Vaulthalla CLI is installed as `vh` and `vaulthalla`. Both invoke the same local command client. Use `vh` in examples unless you prefer the long command name. `vh help <command>` or `--help` anywhere on a command line prints that command's usage and runs nothing.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Find The Command

::docs-table[Common tasks]{kind="generic"}
| Task | Command | Reference |
| --- | --- | --- |
| What does the server fix by itself, and what does it offer? | `vh diag rules`, `vh diag fix` | [vh diag](/cli/diag) |
| Is the server healthy? | `vh status`, `vh health` | [vh health](/cli/health) |
| What is wrong, and why? | `vh diag`, `vh diag explain <finding>` | [vh diag](/cli/diag) |
| Add a person | `vh user create <name> --role <role>` | [vh user](/cli/user) |
| Create a vault | `vh vault create <name> --local` or `--s3 ...` | [vh vault](/cli/vault) |
| Give someone access to a vault | `vh vault role assign <vault> <role> --user <name>` | [vh vault](/cli/vault) |
| List, fetch, upload, move or delete files | `vh fs ls\|get\|put\|mv\|rm <vault> <path>` | [vh fs](/cli/fs) |
| Check or run an S3/R2 sync | `vh vault sync info <vault>`, `vh sync` | [vh sync](/cli/sync) |
| Share a file by link | `vh share create <vault> <path>` | [vh share](/cli/share) |
| Bring back a deleted file | `vh trash list <vault>`, `vh trash restore <vault> <id>` | [vh trash](/cli/trash) |
| Restore an earlier version | `vh recovery list <vault>` | [vh recovery](/cli/recovery) |
| Export vault keys and secrets | `vh vault keys export`, `vh secret export` | [vh secrets](/cli/secrets) |
| Pair Vaulthalla Desktop | `vh device pair` | [vh device](/cli/device) |
| Link another server | `vh peer pair`, `vh peer link <address>` | [vh peer](/cli/peer) |
| Mirror a vault to a linked server | `vh mirror add <vault> --to <server>` | [vh mirror](/cli/mirror) |
| Set up HTTPS | `sudo vh setup nginx` (Linux), `sudo vh setup caddy` (macOS) | [vh setup](/cli/setup) |
| Expose a vault as an S3 bucket | `vh s3-gateway ...` | [vh s3-gateway](/cli/s3-gateway) |

[Command Reference](/cli/command-reference) lists every namespace.

## How The CLI Connects

Most CLI commands connect to the local control socket:

| Platform | Socket | Group |
| --- | --- | --- |
| Linux | `/run/vaulthalla/cli.sock` | `vaulthalla` |
| macOS | `/Library/Application Support/Vaulthalla/run/cli.sock` | `_vaulthalla` |

The socket is intended for local operators. Non-root users need membership in the group and an application user mapped to their uid (`vh user create|set --linux-uid`; the option has that name on macOS too).

Root commands are not a replacement for application permissions. A normal operator should use their own account after [First Run](/getting-started/first-run) binds the admin uid (on macOS the installer binds the installing user).

## Help And Status

```bash
vh
vh help
vh help vault
vh help vault sync
vh version
vh status
```

Running a namespace without a subcommand prints help for that namespace:

```bash
vh vault
vh user
vh role
```

### Exit Codes

`vh` fails fast instead of hanging when the daemon is unavailable, and its exit status is safe to use in scripts:

::docs-table[vh exit codes]{kind="exit-codes"}
| Code | Meaning |
|---|---|
| `0` | Success (`vh status`: healthy) |
| `1` | The command failed, for example an unknown vault, user or group (`vh status`: degraded) |
| `2` | Invalid usage (`vh status`: critical, for example the database is unreachable) |
| `69` | The daemon is not running: nothing listens on the control socket |
| `75` | The daemon did not answer in time (default 10s, `VAULTHALLA_CLI_TIMEOUT` overrides) |
| `76` | The daemon sent an unreadable reply |
| `77` | No permission to open the control socket: run with `sudo` or join the `vaulthalla` group |

```bash
vh status >/dev/null || echo "vaulthalla is not healthy"
```

## Lifecycle Commands

Lifecycle commands modify host services and require `sudo`. They run locally and don't need the daemon.

:::tabs{default="linux" sync="os"}

:::tab[Linux]{value="linux"}
```bash
sudo vh setup db
sudo vh setup remote-db --host <host> --port 5432 --user <user> --database <name> --password-file <path>
sudo vh setup nginx --domain vault.example.com
sudo vh setup nginx --domain vault.example.com --certbot
sudo vh setup nginx --domain vaulthalla.dev --s3-domain s3.vaulthalla.dev --certbot-dns-cloudflare /etc/vaulthalla/certbot/cloudflare.ini
sudo vh teardown nginx
sudo vh teardown db
```

The `--s3-domain` form needs a Cloudflare API token in a root-only credentials file (`dns_cloudflare_api_token = <token>`). See [S3 Gateway Setup](/s3-gateway/setup#create-the-credentials-file).
:::

:::tab[macOS]{value="macos"}
```bash
sudo vh setup caddy --domain vault.home.arpa --trust
sudo vh setup caddy --domain vault.example.com --email you@example.com
sudo vh setup caddy --status
sudo vh teardown caddy
```

The package sets up the database itself; `setup db`, `setup remote-db` and `setup nginx` are Linux commands. `vh setup caddy` on Linux says so and points at nginx. See [Serve Vaulthalla With Caddy](/https/caddy).
:::

:::

For unattended lifecycle automation, use:

```bash
VAULTHALLA_NONINTERACTIVE=1 sudo -E vh setup db
```

or lifecycle options such as `--non-interactive` or `--yes` where available.

### Secrets

A secret key, token, password or recovery code is never an argument, as it would stay in the shell history and the process list, and it is never shown. An option that asks for one, such as `--secret`, refuses a value. `--yes` answers confirmations only, so:

- at a terminal the command asks for the secret, without an echo, also with `--yes`;
- without a terminal it reads the secret from standard input, one line each: `vh email provider resend set --yes < resend.key`;
- with `--non-interactive` or `VAULTHALLA_NONINTERACTIVE=1` at a terminal it asks nothing and says how to give the secret.

This holds for `vh api-key create`, `vh api-key update --secret`, `vh email provider resend set`, `vh email provider ses set --access --secret`,
`vh setup set-super-admin-password`, `vh secret set mfa-pepper` and `vh upstream admin enable --provider-token`. A few commands take the path of a
file that holds a secret instead, such as `vh secret set jwt-secret <file>`.

## Command Conventions

Vaulthalla accepts both long option forms and normalized `--key=value` forms:

```bash
vh vaults --s3 --limit 5
vh vaults --s3 --limit=5
```

Some resources accept either name or id. For scripts, prefer ids once the resource exists.

Use `--json` on commands that support structured output:

```bash
vh vaults --json
```

## Common Operator Flow

:::steps

### Check health

```bash
vh status
```

### Create or verify users and roles

```bash
vh user create alice --role admin
vh group create operators --desc "Operations team"
vh permissions --type vault
```

### Add an S3 API key, if a vault will use a bucket

```bash
vh api-key create r2-main \
  --access <access-key> \
  --provider cloudflare-r2 \
  --endpoint https://<account-id>.r2.cloudflarestorage.com
```

### Create a vault

```bash
vh vault create docs --local --quota 50GB
vh vault create archive --s3 --api-key r2-main --bucket vaulthalla-archive
```

### Inspect sync state

```bash
vh vault sync info archive
vh vault sync dry-run archive
```

### Export recovery material before storing critical data

```bash
vh vault keys export all --recipient <gpg-fingerprint> --output vaulthalla-vault-keys.json.gpg
vh secret export all --recipient <gpg-fingerprint> --output vaulthalla-secrets.json.gpg
```

See [Backup And Recovery](/vaults/backup-and-recovery): these exports are part of a recovery set, not a full backup.

:::

## CLI Security Notes

Treat these outputs as sensitive:

- `vh secret export ...`
- `vh vault keys export ...`
- Any command output that contains provider credentials, tokens, or unencrypted key material.

`vh fs get` writes vault plaintext wherever you point it (or to standard output); `vh fs put` sends the local file's plaintext to the daemon over the control socket, where it is encrypted like a web upload.

Use GPG recipients and files for exports whenever possible. Avoid pasting unencrypted key export output into tickets, chats, terminals with logging, or shell history.

## Reference

[Command Reference](/cli/command-reference) lists every namespace, with one reference page each: its commands, options, types and defaults.
