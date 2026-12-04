![Vaulthalla - The Final Cloud](https://media.vaulthalla.io/Vaulthalla_%20The%20Final%20Cloud.png)

[![build](https://img.shields.io/github/actions/workflow/status/valkyrianlabs/vaulthalla-server/build_and_test.yml?label=build)](https://github.com/valkyrianlabs/vaulthalla-server/actions)
[![release](https://img.shields.io/github/v/release/valkyrianlabs/vaulthalla-server?display_name=tag&label=release&cacheSeconds=3600)](https://github.com/valkyrianlabs/vaulthalla-server/releases)
[![license](https://img.shields.io/github/license/valkyrianlabs/vaulthalla-server?v=2)](https://github.com/valkyrianlabs/vaulthalla-server/blob/main/LICENSE)
![Linux](https://img.shields.io/badge/Linux-amd64-A81D33?logo=debian&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?logo=apple&logoColor=white)
[![AES-256-GCM/NI](https://img.shields.io/badge/AES--256--GCM%2FNI-encrypted-cyan)](https://github.com/valkyrianlabs/vaulthalla-server)

# Vaulthalla: The Final Cloud

**Stop renting back your own data.**

Vaulthalla is sovereignty-first, encrypted, self-hosted storage for hardware you own. It is a compiled C++ daemon,
not a web app bolted onto a database: file contents are encrypted before they reach a disk or (by default) a bucket,
where a new encrypted vault stores only opaquely named objects; one permission model governs the web console, the
`vh` CLI, the S3-compatible gateway and (on Linux) a real filesystem mount; and vaults sync to S3-compatible
providers under budgets you set. It is a rapidly maturing alternative to tools like Nextcloud and MinIO, and it runs on Linux servers and
Apple Silicon Macs.

> 📖 **Documentation: [vaulthalla.io/docs/server](https://vaulthalla.io/docs/server)** covers installation on both platforms,
> HTTPS, administration, storage, sharing, the S3 gateway, the CLI, backup and troubleshooting.

## Platforms

| Platform | Architecture | Install | Status |
| --- | --- | --- | --- |
| Linux: Ubuntu 24.04 LTS (tested), Debian family | amd64 | Valkyrian Labs APT repository `apt.valkyrianlabs.com` (alias `apt.vaulthalla.sh`) | Production |
| macOS 14 Sonoma or later | Apple Silicon (arm64) | Installer package or Homebrew cask | New: [see what is not supported yet](https://vaulthalla.io/docs/server/macos) |

Intel Macs, Windows and ARM Linux are not supported.

## Install

**Don't trust Vaulthalla. Verify it.** Before installing, you're welcome to clone this repository and have your own
AI coding agent audit it for vulnerabilities, hidden telemetry, backdoors and undocumented behavior, using the
read-only prompt in [SECURITY_AUDIT_PROMPT.md](SECURITY_AUDIT_PROMPT.md). The audit runs entirely on your side.
Sharing what it finds is up to you, and nothing is sent to Valkyrian Labs unless you choose to send it. This step is
optional: the install commands below work the same either way.

### Linux

```bash
curl -fsSL https://apt.vaulthalla.sh/install.sh | bash
```

Add `-s -- --interactive` after `bash` to choose an install profile and the Linux user who administers Vaulthalla.
The installer adds the signed APT repository, installs the `vaulthalla` package with PostgreSQL and nginx, and starts
the services. Upgrades arrive through `apt upgrade`. Guide: [Install On Linux](https://vaulthalla.io/docs/server/linux/installation).

### macOS

```bash
brew trust valkyrianlabs/tap                              # once: the meta cask's dependencies load from it
brew install --cask valkyrianlabs/tap/vaulthalla          # server + Vaulthalla Desktop (macOS 27+)
brew install --cask valkyrianlabs/tap/vaulthalla-server   # server only, for headless Macs
```

`valkyrianlabs/tap/vaulthalla-desktop` installs the Desktop app alone, for nodes on other machines. Or download `vaulthalla-<version>-arm64.pkg` from the [releases](https://github.com/valkyrianlabs/vaulthalla-server/releases) and
run `sudo installer -pkg vaulthalla-<version>-arm64.pkg -target /`. The package is self-contained (it bundles
PostgreSQL, Node and Caddy), sets up a hidden `_vaulthalla` service account and its LaunchDaemons, and enrolls you as
the CLI administrator. It is signed by Valkyrian Labs LLC and notarized by Apple, so it also opens from Finder. Guide:
[Install On macOS](https://vaulthalla.io/docs/server/macos/installation).

### Verify a release

Releases after v1.31.0 carry `SHA256SUMS` and `SHA256SUMS.minisig`, a [minisign](https://jedisct1.github.io/minisign/)
signature made with the Valkyrian Labs release-signing key:

```
Key ID:      8AFA8F425EA5D71E
Public key:  RWQe16VeQo/6ihg/DfxyUSrYnU+TU+s6ROD2ziso4gslzXkKksMWT9J+
```

The key is also published at <https://keys.valkyrianlabs.com/minisign/8AFA8F425EA5D71E.pub>. Take it from there or from this page,
not from the release you are checking. In a directory with the downloads:

```bash
minisign -Vm SHA256SUMS -P 'RWQe16VeQo/6ihg/DfxyUSrYnU+TU+s6ROD2ziso4gslzXkKksMWT9J+'
sha256sum -c SHA256SUMS --ignore-missing
```

`minisign` must print `Signature and comment signature verified` and a trusted comment that names `project:vaulthalla`
and the release tag. `sha256sum` must report `OK` for every file you downloaded. The macOS `.pkg` is not listed in
`SHA256SUMS`: it is signed by Valkyrian Labs LLC and notarized by Apple, and ships with its own `.sha256`.

## First Run

1. Sign in to the web console as `admin` with the password generated for your install:

   | | Console | Initial password |
   | --- | --- | --- |
   | Linux | `http://<host>/` | `sudo cat /var/lib/vaulthalla/super_admin_initial_password` |
   | macOS | `http://127.0.0.1:36968` | `sudo cat "/Library/Application Support/Vaulthalla/state/super_admin_initial_password"` |

2. Change it with `vh setup set-super-admin-password` (or keep it and delete that file).
3. Serve it over HTTPS:
   - Linux: `sudo vh setup nginx --domain <domain> --certbot` (Let's Encrypt through nginx)
   - macOS: `sudo vh setup caddy --domain vault.home.arpa --trust` for a home-network name with Vaulthalla's own
     certificate authority, or `--domain vault.example.com` for Let's Encrypt.
4. Create a vault, then export its keys before important data goes in.

## Why Vaulthalla

![Vaulthalla web 'vaults' dashboard](https://media.vaulthalla.io/vaulthalla-web-ultrawide-vault-preview-10-11-26.png)

- **Encrypted at rest, always.** Every vault is AES-256-GCM with per-vault keys; master keys are sealed by the host's
  TPM2 on Linux (or a managed software TPM on VPS hosts) and by the Secure Enclave on macOS. For S3/R2 vaults with
  upstream encryption and the opaque layout (both the default for new vaults since 1.22.1), your storage provider only
  ever sees encrypted, opaquely named objects. It can't see your file names, folders or contents. It can see how many
  objects you store, their sizes and when they change. Vaults created before 1.22 keep file and folder names visible
  to the provider until `vh vault migrate-layout`.
- **A real filesystem on Linux.** Vaults mount at `/mnt/vaulthalla` through a native FUSE driver, governed by the same
  permissions as everything else.
- **Local or S3-backed storage.** Keep vaults on local disks or sync them to S3-compatible providers such as Cloudflare
  R2, with request budgets and price guardrails so a sync can't run up your bill.
- **S3-compatible gateway.** Serve vaults as buckets to the AWS CLI, rclone, SDKs and backup tools.
- **Identities, RBAC and sharing.** Users, groups and roles with global and per-vault permissions; local accounts map to
  Vaulthalla users for the CLI; public and email-validated share links.
- **CLI and web console.** `vh` for operators and automation, a web console for everyone, both enforcing the same rules.
- **HTTPS in one command.** nginx with Let's Encrypt on Linux; Caddy on macOS with Let's Encrypt, Cloudflare DNS, your
  own certificate, or a name-constrained Vaulthalla CA for internal names.
- **Yours.** No vendor account to run it: the daemon, database and keys live on your hardware.

*Vox Populi, Vox Vaulthalla*: the voice of the people is the voice of Vaulthalla. Where Vaulthalla stands on cryptography
and security is set out in the [Declaration of Sovereign Intent](DECLARATION_OF_SOVEREIGN_INTENT.md).

## What Ships Today

| | Feature |
| --- | --- |
| **Production** | Linux package, systemd services, FUSE mount, TPM2 key sealing, nginx/Certbot integration; encrypted local and S3/R2 vaults; sync (cache, sync, mirror); request and price budgets; RBAC; sharing; S3 gateway; web console; `vh` |
| **New** | macOS: signed and notarized installer package and Homebrew cask, launchd services, bundled PostgreSQL, Secure Enclave key sealing, `vh setup caddy`; `vh fs` for file access over the CLI; Finder access through [Vaulthalla Desktop](https://vaulthalla.io/docs/desktop) (the server itself never mounts on macOS) |
| **Experimental** | Hardware video encoding in the optional `vaulthalla-preview-media` package (software encoding is the tested path) |

The full list of platform differences is in [Platform Comparison](https://vaulthalla.io/docs/server/reference/platforms).

## Status

Vaulthalla moves quickly and releases often. Check the [release notes](RELEASE_NOTES.md) before upgrading. Builds from
source are for development only; production installs use the APT package on Linux and the installer package or
Homebrew cask on macOS. Contributors start at [Development Setup](https://vaulthalla.io/docs/server/contributors/development-setup).

## Support

Bug reports and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). For install or runtime issues,
include the output of `vh status` and the recent daemon log: `sudo journalctl -u vaulthalla -n 150 --no-pager` on Linux,
`sudo tail -n 150 /Library/Logs/Vaulthalla/vaulthalla.log /Library/Logs/Vaulthalla/server.log` on macOS.

## License and ownership

Vaulthalla is a product of [Valkyrian Labs LLC](https://valkyrianlabs.com). Copyright © 2025-2026 Valkyrian Labs LLC.

It is free software, licensed under the GNU Affero General Public License, version 3 or later: see [LICENSE](LICENSE)
and [NOTICE](NOTICE). "Vaulthalla" and its logo are trademarks of Valkyrian Labs LLC: see [TRADEMARKS.md](TRADEMARKS.md).
