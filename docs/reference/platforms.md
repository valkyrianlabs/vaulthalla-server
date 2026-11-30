---
title: Platform Comparison
navTitle: Platforms
description: Every operator-visible difference between Vaulthalla on Linux and on macOS - install, services, paths, database, keys, filesystem, HTTPS and CLI.
order: 690
status: published
tags:
  - reference
  - platform
  - linux
  - macos
---

# Platform Comparison

Vaulthalla is one code base: vault formats, encryption, the database schema, RBAC, sharing, sync, cost controls, the S3 gateway, the web console and the CLI's commands behave the same on both platforms. This page lists where they differ. Everything not listed here is shared.

:::toc[On this page]{depth="3" theme="compact"}
:::

## At A Glance

::docs-table[Feature support by platform]{kind="matrix"}
| Feature | Linux | macOS |
| --- | --- | --- |
| Web console, `vh` CLI, S3 gateway, sharing, sync | yes | yes |
| FUSE mount of vaults | yes | no |
| HTTPS with `vh setup nginx` | yes | no |
| HTTPS with `vh setup caddy` | no | yes |
| Own certificate (`--cert` / `--key`) | not automated | yes |
| Remote database (`vh setup remote-db`) | yes | not automated |
| Master key protection | TPM2 (hardware or the managed software TPM) | Secure Enclave |
| Preview converter packages (CAD, media) | yes | no |
| Unattended reboot | yes | with FileVault on, only through `sudo fdesetup authrestart` |

## Support

::docs-table[Support and install]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Architecture | amd64 | arm64 (Apple Silicon) |
| Operating system | Ubuntu 24.04 LTS (tested) | macOS 14 Sonoma or later |
| Install | `apt.valkyrianlabs.com` (alias `apt.vaulthalla.sh`) | `vaulthalla-<version>-arm64.pkg`, or the Homebrew casks `valkyrianlabs/tap/vaulthalla-server` and the `valkyrianlabs/tap/vaulthalla` meta cask (server + Desktop, macOS 27+) |
| Package signing | APT repository signed by the Valkyrian Labs LLC key (`494D71A1EEDDF87BD48E50486D64CB7BDFC30EC6`) | Developer ID (Valkyrian Labs LLC, `ZG2G6V7GLC`) and notarized by Apple, from 1.18.0 |
| Upgrades | `apt upgrade` | Install the newer package, or `brew upgrade --cask valkyrianlabs/tap/vaulthalla-server` |
| Removal | `apt remove` / `apt purge` | `uninstall.sh` / `uninstall.sh --purge` |

## Services

::docs-table[Services]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Manager | systemd | launchd (LaunchDaemons, system domain) |
| Daemon | `vaulthalla.service` | `sh.vaulthalla.server` |
| Web console | `vaulthalla-web.service` | `sh.vaulthalla.web` |
| Database | distribution `postgresql` (or remote) | `sh.vaulthalla.postgres` (bundled) |
| HTTPS proxy | distribution `nginx` | `sh.vaulthalla.caddy` (bundled) |
| Software TPM | `vaulthalla-swtpm.service` when no hardware TPM | none |
| Service account | `vaulthalla` | `_vaulthalla` (hidden, uid 450–499, alias `vaulthalla`) |
| Logs | journald (`journalctl -u vaulthalla`) | `/Library/Logs/Vaulthalla/*.log` |

## Paths

::docs-table[Paths]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Configuration | `/etc/vaulthalla/config.yaml` | `/Library/Application Support/Vaulthalla/config.yaml` |
| State, vault data, sealed secrets | `/var/lib/vaulthalla` | `/Library/Application Support/Vaulthalla/state` |
| CLI socket | `/run/vaulthalla/cli.sock` | `/Library/Application Support/Vaulthalla/run/cli.sock` |
| Mount | `/mnt/vaulthalla` | none |
| Programs | `/usr/bin`, `/usr/lib/vaulthalla`, `/usr/share/vaulthalla` | `/usr/local/bin`, `/usr/local/lib/vaulthalla`, `/usr/local/libexec/vaulthalla`, `/usr/local/share/vaulthalla` |

Full maps: [Runtime Paths](/reference/runtime-paths).

## Database

::docs-table[Database]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Server | Distribution PostgreSQL 16 (11 or newer works), or a remote server | Bundled PostgreSQL 16 |
| Address | local socket / `localhost:5432`, or remote | `127.0.0.1:36971` |
| Setup | Package postinst, `vh setup db`, `vh setup remote-db` | Package postinstall (`vaulthalla-provision`) |
| Remote database | `vh setup remote-db` | Not automated |

## Keys And Encryption

::docs-table[Keys and encryption]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Vault data | AES-256-GCM | AES-256-GCM |
| Master key protection | TPM2: hardware, or the managed software TPM | The Secure Enclave, keys created and used only by the daemon under launchd |
| Reported as | `secrets backend: tpm2` | `secrets backend: secure-enclave` (`file` where the Secure Enclave can't be used, such as some virtual machines) |
| Unattended reboot | Yes | With FileVault on, only through `sudo fdesetup authrestart` (a cold boot waits for the disk to be unlocked) |

See [Encryption](/vaults/encryption#how-master-keys-are-protected).

## Filesystem

::docs-table[Filesystem]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Mount | FUSE at `/mnt/vaulthalla`, `multiuser` | None: the server never mounts (`mount.mode` is always `disabled`; Finder access belongs to Vaulthalla Desktop) |
| File access without a mount | web console, `vh fs`, S3 gateway | web console, `vh fs`, S3 gateway |
| HTTP upload staging | through the mount | a private directory under the state root |

See [Filesystem Access](/vaults/filesystem-access).

## HTTPS

::docs-table[HTTPS]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Command | `sudo vh setup nginx` | `sudo vh setup caddy` |
| Internal names | HTTP only | Vaulthalla CA (name-constrained) |
| Public names | `--certbot` or `--certbot-dns-cloudflare` | Let's Encrypt, or `--dns-cloudflare` |
| Own certificate | not automated | `--cert` / `--key` |

See [HTTPS And Reverse Proxies](/https).

## CLI Access

::docs-table[CLI access]{kind="matrix"}
| Aspect | Linux | macOS |
| --- | --- | --- |
| Group | `vaulthalla` | `_vaulthalla` |
| Enroll a user | `sudo usermod -aG vaulthalla <user>` | `sudo dseditgroup -o edit -a <user> -t user _vaulthalla` |
| Admin binding | `vh setup assign-admin` (or the first CLI user at UID 1000+) | The installing user, at install time |
| Lifecycle commands | `setup db`, `setup remote-db`, `setup nginx`, `teardown db`, `teardown nginx` | `setup caddy`, `teardown caddy` |

## Previews

The optional converter packages `vaulthalla-preview-cad` (STEP models) and `vaulthalla-preview-media` (video and audio probing, poster frames, transcodes) are Debian packages and exist only on Linux. On macOS, previews that need them show that the converter isn't installed; images, PDFs, text and browser-playable media preview as usual.

:::related
- [Linux](/linux) Install, administer and troubleshoot on Ubuntu.
- [macOS](/macos) Install, administer and troubleshoot on Apple Silicon.
- [Runtime Paths](/reference/runtime-paths) Every file, socket and service path.
- [Configuration](/reference/configuration) The `config.yaml` keys, which are the same on both platforms.
:::
