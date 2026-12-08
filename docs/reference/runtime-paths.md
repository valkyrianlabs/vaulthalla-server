---
title: Runtime Paths
description: Reference for Vaulthalla configuration, runtime, state, log, mount, SQL, web, proxy, database and key paths on Linux and macOS.
order: 700
status: published
tags:
  - reference
  - paths
  - operations
---

# Runtime Paths

Use this reference when backing up, troubleshooting, or verifying package layout. The table below covers the paths most tasks need on both platforms. The [Linux](#linux) and [macOS](#macos) sections list every path, and [Network Defaults](#network-defaults) lists the listener ports. The differences are summarized in [Platform Comparison](/reference/platforms).

:::toc[On this page]{depth="3" theme="compact"}
:::

## Common Paths

::docs-table[Common paths on Linux and macOS]{kind="paths" layout="table"}
| Linux path | macOS path | Purpose |
| --- | --- | --- |
| `/etc/vaulthalla/config.yaml` | `/Library/Application Support/Vaulthalla/config.yaml` | Main runtime configuration ([Configuration](/reference/configuration)). |
| `/var/lib/vaulthalla` | `/Library/Application Support/Vaulthalla/state` | State, local vault bodies, sealed secrets. |
| `/run/vaulthalla/cli.sock` | `/Library/Application Support/Vaulthalla/run/cli.sock` | CLI socket. |
| journald (`journalctl -u vaulthalla`); `/var/log/vaulthalla` where file logging is configured | `/Library/Logs/Vaulthalla` | Logs. |
| `/mnt/vaulthalla` | none | FUSE mount. The macOS server never mounts vaults. |
| `/usr/share/vaulthalla` | `/usr/local/share/vaulthalla` | Packaged SQL migrations and templates. |

## Linux

### Core Paths

::docs-table[Linux core paths]{kind="paths" layout="table"}
| Path | Purpose |
| --- | --- |
| `/etc/vaulthalla/config.yaml` | Main runtime configuration. |
| `/run/vaulthalla` | Runtime sockets and transient secrets. |
| `/var/lib/vaulthalla` | Vaulthalla state, local vault bodies, cache/index state (including the encrypted preview cache), and sealed blobs. |
| `/var/lib/vaulthalla/.vh-recovery` | Encrypted local snapshots and local versions ([File Recovery](/vaults/recovery)), one directory per vault. |
| `/var/lib/vaulthalla/.upload-spool` | Unfinished resumable uploads, ciphertext only, one directory per upload; expired uploads are removed ([Uploads](/web-console/uploads#the-upload-spool)). |
| `/var/log/vaulthalla` | Log location where file logging is configured. |
| `/mnt/vaulthalla` | FUSE filesystem mount. |
| `/usr/share/vaulthalla/psql` | Packaged SQL schema and migration assets. |
| `/usr/lib/vaulthalla/helpers` | Optional preview converter helpers from `vaulthalla-preview-cad` and `vaulthalla-preview-media` (`preview.derive.helper_dir`). |
| `/usr/bin/vaulthalla-price-bot` | The server's own price bot, from the `vaulthalla-price-bot` package; run by `vaulthalla.service` as a child ([Managed Price Bot](/reference/configuration#managed-price-bot)). |
| `/var/lib/vaulthalla/price-bot` | The price bot's `state/` and `public/` (its signed releases and `health.json`), mode 0700. Rebuilt by the price bot when lost. |
| `/var/lib/vaulthalla/price-cache/catalogs` | Verified price catalogs, one directory per publisher. |
| `/usr/share/vaulthalla-web` | Packaged web runtime. |
| `/var/cache/vaulthalla-web` | Web runtime cache. |

### Services

::docs-table[Linux services]{kind="generic"}
| Service | Purpose |
| --- | --- |
| `vaulthalla.service` | Core daemon. Owns the CLI socket `/run/vaulthalla/cli.sock`. |
| `vaulthalla-web.service` | Web console runtime. |
| `vaulthalla-swtpm.service` | Managed software TPM fallback. |

### Nginx Paths

::docs-table[Nginx paths]{kind="paths" layout="table"}
| Path | Purpose |
| --- | --- |
| `/usr/share/vaulthalla/nginx/vaulthalla.conf` | Packaged Nginx template. |
| `/etc/nginx/sites-available/vaulthalla` | Managed site configuration. |
| `/etc/nginx/sites-enabled/vaulthalla` | Enabled site symlink. |
| `/var/lib/vaulthalla/nginx_site_managed` | Marker for package-managed Nginx state. |

Use `sudo vh setup nginx` and `sudo vh teardown nginx` instead of editing managed state by hand when possible.

### TPM Paths

::docs-table[TPM paths]{kind="paths" layout="table"}
| Path | Purpose |
| --- | --- |
| `/dev/tpmrm0` | Preferred hardware TPM resource manager device. |
| `/dev/tpm0` | Hardware TPM fallback device. |
| `/var/lib/swtpm/vaulthalla` | Software TPM state. |
| `/run/vaulthalla-swtpm/swtpm.sock` | Software TPM command socket (`0600`, in a `0700` directory of the `vaulthalla` account); the control channel is `swtpm.sock.ctrl` beside it. The software TPM opens no network port. |

Sealed key blobs are stored in Vaulthalla state. Treat TPM and sealed key state as sensitive backup material.
The price bot's signing key is another (`.sealed_price_catalog_publisher.blob`): losing it only means the server
generates a new one and its price bot publishes again under it. The device listener's key is one of them
(`.sealed_device_tls.blob`); its public certificate sits beside it as
`device_server_certificate.pem` (in `…/state` on macOS). Losing the key means every paired Desktop has to pair again
(see [Paired Devices](/admin/devices)).

### CLI Socket

The CLI connects to:

```text
/run/vaulthalla/cli.sock
```

If `vh` fails with a permission error, check the socket, your groups and the service ([Linux Troubleshooting](/linux/troubleshooting#cli-cannot-connect)):

```bash
ls -l /run/vaulthalla/cli.sock
id
getent group vaulthalla
systemctl status vaulthalla.service
```

## macOS

### Data And Configuration

Everything that holds data belongs to the hidden `_vaulthalla` account.

::docs-table[macOS data and configuration paths]{kind="paths" layout="table"}
| Path | Owner | Mode | Purpose |
| --- | --- | --- | --- |
| `/Library/Application Support/Vaulthalla` | `root:wheel` | `0755` | Service root. |
| `/Library/Application Support/Vaulthalla/config.yaml` | `root:_vaulthalla` | `0640` | Runtime configuration. Written only when missing. |
| `/Library/Application Support/Vaulthalla/state` | `_vaulthalla` | `0700` | Vault data (ciphertext), sealed secrets (`.sealed_*.blob`, bound to this Mac's Secure Enclave), previews cache, upload staging, unfinished resumable uploads (`.upload-spool`), local snapshots and versions (`.vh-recovery`), the initial admin password. |
| `/Library/Application Support/Vaulthalla/run` | `_vaulthalla` | `0750` | The CLI socket `cli.sock` (`0660`, group `_vaulthalla`) and the one-time database password handoff. |
| `/Library/Application Support/Vaulthalla/postgres` | `_vaulthalla` | `0700` | The bundled PostgreSQL cluster (`data/`) and its socket. |
| `/Library/Application Support/Vaulthalla/caddy` | `_vaulthalla` | `0700` | After `vh setup caddy`: the Caddyfile, certificates, ACME account and the Vaulthalla CA. |
| `/Library/Application Support/Vaulthalla/vaulthalla-local-ca.crt` |  | `0644` | The Vaulthalla CA certificate to install on devices (internal names). |
| `/Library/Application Support/Vaulthalla/mount` | `_vaulthalla` | `0700` | Unused: the server never mounts vaults on macOS. |
| `/Library/Application Support/Vaulthalla/uninstall.sh` | `root:wheel` | `0755` | Copy kept outside the package receipt so uninstalling still works after the program files are gone. |
| `/Library/Application Support/Vaulthalla/vaulthalla-provision` | `root:wheel` | `0755` | Copy kept outside the package receipt for the same reason. |
| `/Library/Logs/Vaulthalla` | `_vaulthalla` | `0750` | `vaulthalla.log`, `server.log`, `web.log`, `postgres.log`, `caddy.log`. |

### Programs

::docs-table[macOS program paths]{kind="paths" layout="table"}
| Path | Purpose |
| --- | --- |
| `/usr/local/bin/vh`, `vaulthalla`, `vaulthalla-cli`, `vaulthalla-server` | CLI and daemon. |
| `/usr/local/lib/vaulthalla` | `vaulthalla-provision`, `vaulthalla-caddy`, the lifecycle utility, bundled libraries (`lib*.dylib`). |
| `/usr/local/libexec/vaulthalla/postgresql` | Bundled PostgreSQL 16. |
| `/usr/local/libexec/vaulthalla/node` | Node runtime for the web console. |
| `/usr/local/libexec/vaulthalla/caddy/caddy` | Caddy with the Cloudflare DNS module. |
| `/usr/local/share/vaulthalla` | SQL migrations, configuration and LaunchDaemon templates, libmagic database. |
| `/usr/local/share/vaulthalla-web` | Web console. |
| `/Library/LaunchDaemons/sh.vaulthalla.{server,web,postgres,caddy}.plist` | LaunchDaemons. |

## Network Defaults

::docs-table[Network defaults]{kind="generic"}
| Listener | Default | Platform |
| --- | --- | --- |
| Web runtime | `127.0.0.1:36968` | both |
| WebSocket server | `127.0.0.1:36969` | both |
| HTTP server (previews, downloads, uploads) | `127.0.0.1:36970` | both |
| S3 gateway (disabled by default) | `127.0.0.1:39000` | both |
| Device listener (Vaulthalla Desktop; every interface after `vh device remote enable`) | `127.0.0.1:36972` | both |
| Bundled PostgreSQL | `127.0.0.1:36971` | macOS |
| Caddy | `:80`, `:443` (after `vh setup caddy`) | macOS |

These listeners are intended for local service wiring and the HTTPS proxy, not direct public exposure; the device
listener is the exception once remote connections are on (mutual TLS with pinned keys, see
[Paired Devices](/admin/devices) and [Direct Device Connections](/admin/direct-connections)). The isolated development instance adds 100 to the Vaulthalla ports.

:::related
- [Platform Comparison](/reference/platforms) Where Linux and macOS differ beyond paths.
- [Configuration](/reference/configuration) The `config.yaml` keys.
- [Backup And Recovery](/vaults/backup-and-recovery) What to back up from these paths.
- [Paired Devices](/admin/devices) The device listener and its sealed key.
:::
