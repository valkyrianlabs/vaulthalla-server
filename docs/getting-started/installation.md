---
title: Install Vaulthalla
navTitle: Install
description: Choose a platform and install Vaulthalla - Linux through APT or macOS through the installer package or Homebrew.
order: 10
status: published
tags:
  - install
  - setup
  - operator
---

# Install Vaulthalla

Vaulthalla runs on Linux (amd64) and on Apple Silicon Macs. Pick your platform below and run the one install command. Both platforms run the same daemon, web console, CLI, encryption, access control, sharing and S3 gateway; they differ in how the service is installed and managed, how master keys are protected, and whether vaults can be mounted as a filesystem.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Quick Install

:::tabs{default="linux" sync="os"}

:::tab[Linux]{value="linux"}
```bash
curl -fsSL https://apt.vaulthalla.sh/install.sh | bash
```

The installer adds the signed Vaulthalla APT repository and installs the `vaulthalla` package with PostgreSQL and nginx. Add `-s -- --interactive` after `bash` to choose an install profile and the Linux user who administers Vaulthalla.

When it finishes, sign in at `https://<host>/` as `admin` with the password in `/var/lib/vaulthalla/super_admin_initial_password`. Your browser asks you to accept the host's local certificate the first time.

Full guide: [Install On Linux](/linux/installation). If the install fails: [Linux Troubleshooting](/linux/troubleshooting).
:::

:::tab[macOS]{value="macos"}
With Homebrew:

```bash
brew trust valkyrianlabs/tap                              # once: the meta cask's dependencies load from it
brew install --cask valkyrianlabs/tap/vaulthalla          # server + Vaulthalla Desktop (macOS 27+)
brew install --cask valkyrianlabs/tap/vaulthalla-server   # server only, for headless Macs
```

Or with the installer package: download `vaulthalla-<version>-arm64.pkg` from the [GitHub releases](https://github.com/valkyrianlabs/vaulthalla-server/releases), then:

```bash
sudo installer -pkg vaulthalla-<version>-arm64.pkg -target /
```

The package is signed by Valkyrian Labs LLC and notarized by Apple, so it also opens from Finder.

When it finishes, sign in at `http://127.0.0.1:36968` as `admin` with the password in `/Library/Application Support/Vaulthalla/state/super_admin_initial_password`.

Full guide: [Install On macOS](/macos/installation). If the install fails: [macOS Troubleshooting](/macos/troubleshooting).
:::

:::

## Choose A Platform

::docs-table[Linux and macOS compared]{kind="generic"}
| Topic | Linux | macOS |
| --- | --- | --- |
| Hardware | amd64 (x86-64) | Apple Silicon (arm64) |
| Operating system | Ubuntu 24.04 LTS (tested) | macOS 14 Sonoma or later |
| Install channel | APT, `apt.valkyrianlabs.com` (alias `apt.vaulthalla.sh`) | Installer package or Homebrew cask |
| Service manager | systemd | launchd |
| Database | Distribution PostgreSQL (local or remote) | Bundled PostgreSQL 16 |
| Master key protection | TPM2 (hardware or software TPM) | Secure Enclave |
| Filesystem mount | FUSE at `/mnt/vaulthalla` | Not in the package |
| HTTPS | `vh setup nginx` | `vh setup caddy` |
| Status | Production | Production; see [what is not supported yet](/macos#not-yet-supported) |

For a server you will rely on, Linux is the more complete platform. A Mac is a good fit for a home or small-office server where the web console, sync, sharing and the S3 gateway cover how you reach your files.

## After Installing

:::steps

### Sign in and change the generated password

Every install generates its own `admin` password and stores a plaintext copy that only root can read. Follow [First Run](/getting-started/first-run).

### Serve it over HTTPS

[nginx on Linux](/https/nginx) or [Caddy on macOS](/https/caddy), for a private network name or a public domain.

### Create a vault and plan backups

[Local Vaults](/vaults/local-vaults), [S3 And R2 Vaults](/vaults/s3-r2-vaults), and [Backup And Recovery](/vaults/backup-and-recovery) before important data goes in.

:::

## Don't Trust Vaulthalla. Verify It.

Your data deserves more than a promise.

Vaulthalla is open-source because we believe security claims should be independently verifiable. Before installing, we encourage you to clone the source code and have your preferred AI coding agent investigate it for vulnerabilities, hidden telemetry, backdoors, and undocumented behavior.

You don't need our permission, our tools, or our involvement.

If your audit discovers something concerning, we'd appreciate hearing about it, but the decision to share those findings is entirely yours.

An automated audit cannot guarantee software security, but independent scrutiny is an important part of establishing trust.

```bash
git clone https://github.com/valkyrianlabs/vaulthalla-server.git
cd vaulthalla-server
```

Then open your AI coding agent in that folder and paste the prompt from [`SECURITY_AUDIT_PROMPT.md`](https://github.com/valkyrianlabs/vaulthalla-server/blob/main/SECURITY_AUDIT_PROMPT.md). The file also shows a one-line command that copies the prompt to your clipboard.

:::callout[The audit stays with you]{variant="info"}
The audit runs locally with the agent you choose. Nothing in Vaulthalla starts an audit, sends your code or findings to Valkyrian Labs, or adds telemetry. The prompt tells your agent to change nothing, to ask you before preparing a report, and to send nothing without your explicit approval.
:::

This step is optional. If you want to audit first, do it before you run the install command above.

## Building From Source

Source builds (`make install`, `make dev`) are for development. Production installs use the APT package on Linux and the installer package or Homebrew cask on macOS. See [Development Setup](/contributors/development-setup).
