---
title: vh setup and vh teardown
navTitle: setup, teardown
description: Reference for vh setup and vh teardown - database, nginx, Caddy, local TLS and super admin setup, and their teardowns.
order: 111
status: published
tags:
  - cli
  - reference
---

# vh setup and vh teardown

`vh setup` and `vh teardown` install and remove the pieces around the daemon: the database, the reverse proxy and
its certificates, and the binding of the first administrator. The database, remote database, nginx, Caddy and
teardown commands change host services and run with `sudo`; they work locally and don't need the daemon.

`setup db`, `setup remote-db`, `setup nginx` and their teardowns are Linux commands; `setup caddy` and
`teardown caddy` (alias `https`) are macOS commands, and each platform says so instead of running the other's.

```bash
sudo vh setup db
sudo vh setup remote-db --host <host> --port 5432 --user <user> --database <name> --password-file <path>
sudo vh setup nginx --domain vault.example.com --certbot
sudo vh setup nginx --domain vaulthalla.dev --s3-domain s3.vaulthalla.dev --certbot-dns-cloudflare /etc/vaulthalla/certbot/cloudflare.ini
sudo vh setup caddy --domain <name> --email <address>
vh setup assign-admin
vh setup set-super-admin-password
vh setup guide
vh setup change trash
```

:::toc[On this page]{depth="2" theme="compact"}
:::

## Setup

::docs-table[vh setup]{#vh-setup-commands kind="commands" from="cli:setup" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `assign-admin` |  | `assign_admin, claim-admin` | write | Explicitly claim or verify initial CLI super-admin ownership for the current operator. |
| `db` |  | `database, postgres` | write | Bootstrap Vaulthalla local PostgreSQL integration (role/database) and hand off schema/migrations to normal runtime startup. |
| `remote-db` |  | `remote_db, remote, rdb` | write | Configure Vaulthalla to use a remote PostgreSQL database. |
| `nginx` |  | `proxy` | write | Generate/deploy Vaulthalla-managed nginx config from canonical runtime config, then validate and reload conservatively. |
| `local-tls` |  | `tls` | write | Create or renew the local HTTPS certificate (/etc/vaulthalla/tls/local.crt) that nginx serves when no public certificate is configured: self-signed, ECDSA P-256, valid 825 days, covering this host's names and addresses. |
| `caddy` |  | `https` | write | macOS: serve Vaulthalla over HTTPS through Caddy (the console, WebSockets, uploads and downloads, and optionally the S3 gateway), with certificates handled automatically: Vaulthalla's own CA for internal names, Let's Encrypt for public ones, Cloudflare DNS when the host isn't reachable from the internet, or your own files. |
| `set-super-admin-password` |  | `super-admin-password` | write | Change the web console password of the built-in super-admin account ('admin'). |
| `guide` |  |  | write | Go through the settings a new server's owner should decide, one question at a time: what each does, what is set, what is recommended. |
| `change` |  |  | write | Change one setting step by step: which one, for which vaults, the choices with what is set and what is recommended, and what happens because of it before anything is saved. |

### `vh setup assign-admin`

::usage[vh setup assign-admin]

A normal CLI command, run without `sudo`: it claims (or confirms) the CLI super-admin binding for the Linux user
running it. See [First Run](/getting-started/first-run).

### `vh setup db`

::usage[vh setup db]

### `vh setup remote-db`

::usage[vh setup remote-db --host <hostname> --user <username> --database <database> --password-file <path> [--port <port>] [--pool-size <size>] [--interactive]]

::docs-table[vh setup remote-db]{kind="options" from="cli:setup remote-db" complete}
| Option | Aliases | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- | --- |
| `--host` |  | `hostname` |  | yes | Remote PostgreSQL host. |
| `--user` | `-u` | `username` |  | yes | Remote PostgreSQL user. |
| `--database` | `--db, --name` | `database` |  | yes | Remote PostgreSQL database name. |
| `--password-file` | `--password-path, --pw-file` | `path` |  | yes | Path to file containing remote DB password. |
| `--port` | `-p` | `port` | `5432` | no | Remote PostgreSQL port. |
| `--pool-size` |  | `size` |  | no | Database pool size. |
| `--interactive` | `-i` | `flag` |  | no | Prompt for missing remote DB values. |

### `vh setup nginx`

::usage[vh setup nginx [--domain <domain>] [--s3-domain <domain>] [--certbot-dns-cloudflare <credentials>] [--certbot] [--plain-http]]

`setup nginx` checks for the generated initial `admin` password first. If it is still in use and its plaintext copy
(`/var/lib/vaulthalla/super_admin_initial_password`) still exists, it offers to change the password, delete the file
and keep the password, continue, or cancel. Run without a terminal, it warns and continues.

The `--s3-domain` form needs a Cloudflare API token in a root-only credentials file
(`dns_cloudflare_api_token = <token>`). See [S3 Gateway Setup](/s3-gateway/setup#create-the-credentials-file).

::docs-table[vh setup nginx]{kind="options" from="cli:setup nginx" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--domain` | `-d` | `domain` |  | Domain to configure for Vaulthalla nginx integration. |
| `--s3-domain` |  | `domain` |  | Dedicated HTTPS hostname for the S3 gateway (must differ from --domain). Requires --certbot-dns-cloudflare `<credentials>`; --certbot cannot be combined with it. |
| `--certbot-dns-cloudflare` |  | `credentials` |  | Issue/renew one certificate covering --domain and --s3-domain through Cloudflare DNS-01 (python3-certbot-dns-cloudflare); no inbound port 80 is needed. `<credentials>` is a root-owned, mode 0600 file containing the line 'dns_cloudflare_api_token = `<token>`', where the token has Zone > DNS > Edit on the zones of both hostnames. Certbot renewals keep reading the file, so leave it in place. Conventional path: /etc/vaulthalla/certbot/cloudflare.ini. |
| `--certbot` |  | `flag` |  | Issue/renew a Let's Encrypt certificate for --domain with the certbot nginx plugin (HTTP-01: the domain must reach this host on port 80). Not supported with --s3-domain. |
| `--plain-http` |  | `flag` |  | Serve plain HTTP only, without the local HTTPS certificate. Only behind another TLS terminator (a tunnel or load balancer that already provides HTTPS). |

### `vh setup local-tls`

::usage[vh setup local-tls [--force] [--quiet]]

::docs-table[vh setup local-tls]{kind="options" from="cli:setup local-tls" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--force` |  | `flag` |  | Regenerate the certificate even if the current one is still valid. |
| `--quiet` |  | `flag` |  | Print only when a new certificate was created. |

### `vh setup caddy`

::usage[vh setup caddy [options]]

macOS only. Every option is described in [Serve Vaulthalla With Caddy](/https/caddy#options).

```bash
sudo vh setup caddy --domain <name> [--s3-domain <name>|none] [--internal] [--ca-scope <domain>]
sudo vh setup caddy --domain <name> --dns-cloudflare <credentials>
sudo vh setup caddy --domain <name> --cert <file> --key <file>
sudo vh setup caddy [--listen <address>] [--trust] [--hosts-entry] [--dry-run] [--status]
```

::docs-table[vh setup caddy]{kind="options" from="cli:setup caddy" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--domain` | `-d` | `domain` |  | The console's hostname. Names under .home.arpa, .internal, .lan, .local, .localhost or .test get a certificate from Vaulthalla's own CA; other names get Let's Encrypt. Required the first time; later runs reuse it. |
| `--s3-domain` |  | `domain` |  | A second hostname for the S3 gateway (path-style requests), served with the same kind of certificate. |
| `--ca-scope` |  | `domain` |  | Internal CA only: let it sign for this domain and everything under it (e.g. home.arpa) instead of only the configured hostnames, so a new hostname later needs no new CA on clients. |
| `--email` |  | `address` |  | Contact address for the Let's Encrypt account (expiry notices). |
| `--dns-cloudflare` |  | `credentials` |  | Get the public certificate through Cloudflare DNS (DNS-01; no inbound port 80/443 needed). `<credentials>` is a root-owned 0600 file with the line 'dns_cloudflare_api_token = `<token>`' (the same file `vh setup nginx` uses); the token needs Zone > DNS > Edit. |
| `--cert` |  | `file` |  | Use your own certificate chain (PEM; with --key). Copied in; rerun to replace it before it expires. |
| `--key` |  | `file` |  | The private key of --cert (PEM, unencrypted); stored readable by the service only. |
| `--listen` |  | `address` |  | Listen on this address only instead of every interface. |
| `--internal` |  | `flag` |  | Use Vaulthalla's own CA whatever the hostname's suffix. |
| `--acme-staging` |  | `flag` |  | Use Let's Encrypt's staging service (untrusted certificates, generous limits) to rehearse. |
| `--trust` |  | `flag` |  | Also trust Vaulthalla's CA on this Mac (System keychain; macOS asks you to confirm). |
| `--hosts-entry` |  | `flag` |  | Also point the hostname(s) at this Mac in its /etc/hosts (a marked line, removed by teardown). |
| `--dry-run` |  | `flag` |  | Print the Caddyfile that would be used and change nothing. |
| `--status` |  | `flag` |  | Show the configured hostnames, the certificate being served and the daemon's state. |

### `vh setup set-super-admin-password`

::usage[vh setup set-super-admin-password]

Changes the web console password of the built-in `admin` account. Only the local user bound as the super admin may run
it, without `sudo`; it ends the account's web sessions and removes the generated initial password file. The new password is
typed twice, without an echo. Without a terminal it is read once from [standard input](/cli#secrets).

### `vh setup guide`

::usage[vh setup guide]

The [setup guide](/getting-started/web-console#setup-guide) in a terminal: the same questions, the same answers and the
same place to go on from as in the web console. Type a number and Enter; Enter alone takes the number in brackets, `b` goes
back, `r` uses the recommended settings for the rest, `q` stops and keeps your place. Once every question is
answered, it shows what is set and asks whether you want to go through them again. Super admins only, without `sudo`.

Two answers need something the terminal can't give: passkeys belong to the web console's address, and vaults and buckets are
added with their own commands, which the guide names. Without a terminal (in a script or a pipe) it asks nothing and prints
what is set and what is still open.

### `vh setup change`

::usage[vh setup change]

[Changing something step by step](/getting-started/web-console#change-something-step-by-step) in a terminal. Type the number
of a line, or at the first question a word for what you're looking for. `vh setup change trash` starts with that setting;
if a word fits several, it asks which one. `b` goes back and Enter alone stops.

Before it saves, it shows the old value, the new one and what happens because of it, and asks; Enter alone means no. After
saving, `u` undoes the change, unless files go for good because of it. Super admins only, without `sudo`. Without a
terminal it asks nothing and prints what can be changed and what is set.

## Teardown

```bash
sudo vh teardown nginx
sudo vh teardown db
sudo vh teardown caddy [--purge]
```

::docs-table[vh teardown]{#vh-teardown-commands kind="commands" from="cli:teardown" complete}
| Command | Arguments | Aliases | Effect | Summary |
| --- | --- | --- | --- | --- |
| `nginx` |  | `proxy` | destructive | Disable/remove Vaulthalla-managed nginx site integration only. |
| `caddy` |  | `https` | destructive | macOS: stop and remove Vaulthalla's Caddy HTTPS front end. |
| `db` |  | `database, postgres` | destructive | Disable/remove Vaulthalla local PostgreSQL integration (role/database). |

### `vh teardown nginx`

::usage[vh teardown nginx]

### `vh teardown caddy`

::usage[vh teardown caddy [--purge]]

::docs-table[vh teardown caddy]{kind="options" from="cli:teardown caddy" complete}
| Option | Aliases | Type | Default | Summary |
| --- | --- | --- | --- | --- |
| `--purge` |  | `flag` |  | Also delete the certificates, the ACME account and Vaulthalla's internal CA (clients that trusted it keep trusting it until removed there). |

### `vh teardown db`

::usage[vh teardown db]
