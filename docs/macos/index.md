---
title: Vaulthalla On macOS
navTitle: macOS Overview
description: What Vaulthalla runs on a Mac, what is supported today, what is not yet, and how it differs from Linux.
order: 50
status: published
tags:
  - macos
  - platform
  - operator
---

# Vaulthalla On macOS

Vaulthalla runs on Apple Silicon Macs as a headless system service: the same C++ daemon, web console, `vh` CLI, encrypted vaults, RBAC, sharing and S3 gateway as on Linux, started at boot by launchd before anyone logs in. It installs from a self-contained installer package or a Homebrew cask, and both run the same package.

To install the server now:

```bash
brew install --cask valkyrianlabs/tap/vaulthalla-server
```

Then sign in at `http://127.0.0.1:36968` as `admin`. [Install On macOS](/macos/installation) has the installer package, the Desktop cask and the first password.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Requirements

::docs-table[macOS requirements]{kind="generic"}
| Requirement | Supported |
| --- | --- |
| Hardware | Apple Silicon (arm64). Intel Macs are not supported. |
| macOS | 14 (Sonoma) or later. |
| Disk | Room for vault data, the bundled PostgreSQL database and previews under `/Library/Application Support/Vaulthalla`. |
| Accounts | An administrator account to install (the installer asks for its password). |

Nothing else is required: the package brings its own PostgreSQL, Node runtime, Caddy and libraries, so a Mac without Homebrew or Xcode tools runs it.

## What Runs

The package installs four LaunchDaemons in the system domain. All of them run as `_vaulthalla`, a hidden role account the installer creates; none runs as root.

::docs-table[LaunchDaemons]{kind="generic"}
| LaunchDaemon | Role | Listens on |
| --- | --- | --- |
| `sh.vaulthalla.postgres` | The bundled PostgreSQL 16 cluster, private to Vaulthalla | `127.0.0.1:36971` and a socket only `_vaulthalla` can reach |
| `sh.vaulthalla.server` | The Vaulthalla daemon | `127.0.0.1:36969` (WebSocket), `127.0.0.1:36970` (HTTP), the CLI socket |
| `sh.vaulthalla.web` | The web console | `127.0.0.1:36968` |
| `sh.vaulthalla.caddy` | HTTPS front end, only after [`vh setup caddy`](/https/caddy) | `:80` and `:443` |

Every listener except Caddy binds to the loopback address, so nothing is reachable from your network until you set up HTTPS.

## Supported Today

:::cards{columns="2" cardTheme="muted"}

:::card[Installer package and Homebrew]{href="/macos/installation" linkScope="title"}
A `.pkg` you open in Finder or install from the command line, or Homebrew: `vaulthalla-server`, `vaulthalla-desktop`, or the `vaulthalla` meta cask that installs both. Upgrades reinstall over the top and keep every vault.
:::

:::card[HTTPS through Caddy]{href="/https/caddy" linkScope="title"}
`sudo vh setup caddy --domain vault.home.arpa` with certificates from a Vaulthalla CA, Let's Encrypt, Cloudflare DNS or your own files.
:::

:::card[Encrypted vaults and sync]{href="/vaults" linkScope="title"}
Local and S3/R2 vaults, AES-256-GCM at rest, sync strategies and cost controls, exactly as on Linux.
:::

:::card[Web console, CLI, sharing, S3 gateway]{href="/getting-started/first-run" linkScope="title"}
The installing user is enrolled for `vh` and becomes the CLI `admin`. Other local users can be enrolled.
:::

:::

## Not Yet Supported

:::callout[Know these limits before you rely on a Mac]{variant="warning"}
- **No Finder access from the server itself.** The server never mounts vaults on macOS. Finder access comes from Vaulthalla Desktop (the `vaulthalla` meta cask installs it beside the server), which shows the vaults you choose in Finder through Apple's File Provider: see [Vaulthalla Desktop: Finder](https://vaulthalla.io/docs/desktop/finder). Without Desktop, use the web console, the S3 gateway, or [`vh fs`](/cli/fs). See [Filesystem Access](/vaults/filesystem-access#on-macos).
- **Unattended restarts need `fdesetup authrestart` when FileVault is on.** A cold boot waits at the FileVault login before any daemon runs. See [Restarts And FileVault](/macos/administration#restarts-and-filevault).
- **`vh setup nginx`, `vh setup db` and `vh setup remote-db` are Linux commands.** On macOS the package sets up its own database, and HTTPS goes through Caddy.
:::

## How macOS Differs From Linux

Shared behavior is documented once; the differences that matter to an operator are summarized here and in detail in [Platform Comparison](/reference/platforms).

::docs-table[Linux and macOS compared]{kind="generic"}
| Topic | Linux | macOS |
| --- | --- | --- |
| Install channel | APT (`apt.valkyrianlabs.com`, alias `apt.vaulthalla.sh`) | Installer package or Homebrew cask |
| Service manager | systemd units | launchd LaunchDaemons |
| Service account | `vaulthalla` | `_vaulthalla` (hidden; the alias `vaulthalla` resolves to it) |
| Database | Distribution PostgreSQL, set up by the package | Bundled PostgreSQL 16, private to Vaulthalla |
| Key protection | TPM2 (hardware or managed software TPM) | Secure Enclave (keys usable only by the daemon under launchd) |
| Filesystem mount | FUSE at `/mnt/vaulthalla` | None: the server never mounts (Finder access belongs to Vaulthalla Desktop) |
| HTTPS | `vh setup nginx` | `vh setup caddy` |
| CLI access | `vaulthalla` group + UID binding | `_vaulthalla` group; the installing user is enrolled automatically |

## Next Steps

:::related
- [Install on macOS](/macos/installation) Homebrew, the installer package, upgrade and uninstall.
- [Administer the macOS service](/macos/administration) launchd, logs, CLI access, the bundled database and FileVault.
- [Serve Vaulthalla over HTTPS with Caddy](/https/caddy) Internal CA, Let's Encrypt or your own certificate.
- [macOS Troubleshooting](/macos/troubleshooting) Installer, daemon, database, CLI and Caddy problems.
:::
