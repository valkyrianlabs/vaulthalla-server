---
title: Vaulthalla Documentation
navTitle: Home
description: Install, operate, secure, back up and troubleshoot Vaulthalla, the self-hosted encrypted cloud, on Linux and macOS.
order: 1
status: published
tags:
  - overview
  - operator
---

# Vaulthalla Documentation

Vaulthalla is **the final cloud**: sovereign, encrypted storage on hardware you own. A native C++ daemon encrypts file contents before they reach a disk or, with upstream encryption (the default), a bucket. New encrypted vaults store only opaquely named objects there: the provider can't see file names, folders or contents, only how many objects there are, their sizes and when they change. The daemon enforces one set of permissions across the web console, the `vh` CLI, the S3-compatible gateway and (on Linux) a real filesystem mount, and syncs vaults to S3-compatible providers under cost limits you set. It runs on Linux and on Apple Silicon Macs.

These pages are for the people who install and run it, and the people who use it. Contributor documentation is under [Contributors](/contributors/README).

:::toc[On this page]{depth="2" theme="compact"}
:::

## Start Here

:::cards{columns="2" cardTheme="muted"}

:::card[Install Vaulthalla]{href="/getting-started/installation" linkScope="title" eyebrow="Linux or macOS"}
Choose a platform and install from APT, the macOS installer package, or Homebrew.
:::

:::card[First Run]{href="/getting-started/first-run" linkScope="title"}
Sign in, secure the generated admin password, confirm CLI access, and create a vault.
:::

:::card[How To Use Vaulthalla Well]{href="/getting-started/use-vaulthalla-well" linkScope="title" eyebrow="Five minutes"}
Seven things Vaulthalla assumes about how you use it, with one example each.
:::

:::card[HTTPS]{href="/https" linkScope="title"}
Serve the console on a home-network name or a public domain: nginx on Linux, Caddy on macOS.
:::

:::

## Your Platform

:::cards{columns="2" cardTheme="muted"}

:::card[Linux]{href="/linux" linkScope="title" eyebrow="amd64 · Ubuntu 24.04"}
The Debian package, systemd services, TPM2 key sealing, the FUSE mount, PostgreSQL and nginx integration. [Install](/linux/installation) · [Administer](/linux/administration) · [Troubleshoot](/linux/troubleshooting)
:::

:::card[macOS]{href="/macos" linkScope="title" eyebrow="Apple Silicon · macOS 14+"}
The installer package or Homebrew cask, launchd LaunchDaemons, a bundled PostgreSQL and Caddy. [Install](/macos/installation) · [Administer](/macos/administration) · [Troubleshoot](/macos/troubleshooting)
:::

:::

Every difference between the two is in [Platform Comparison](/reference/platforms); everything else on this site applies to both.

## Daily Operation

:::cards{columns="3" cardTheme="muted"}

:::card[Web Console]{href="/getting-started/web-console" linkScope="title"}
Files, previews, shares, vaults, users, cost control, health and notifications in the browser.
:::

:::card[CLI Guide]{href="/cli" linkScope="title"}
`vh` for status, users, roles, vaults, sync, API keys, secrets, budgets and file transfers.
:::

:::card[Vaults]{href="/vaults" linkScope="title"}
Local and S3/R2 vaults, ownership, permissions, and [filesystem access](/vaults/filesystem-access).
:::

:::card[Sync]{href="/vaults/sync" linkScope="title"}
Cache, sync or mirror strategies, dry-runs, S3 Inventory imports and conflict resolution.
:::

:::card[Sharing]{href="/sharing" linkScope="title"}
Public and email-validated share links with expiry, limits and upload policies.
:::

:::card[Lockbox]{href="/lockbox" linkScope="title"}
Ask someone for passwords or keys through a one-time link, sealed in their browser so only you can open it.
:::

:::card[S3 Gateway]{href="/s3-gateway" linkScope="title"}
Vaults as S3 buckets for the AWS CLI, rclone, MinIO mc, SDKs and backup tools.
:::

:::

## Safety And Recovery

:::cards{columns="3" cardTheme="muted"}

:::card[Encryption]{href="/vaults/encryption" linkScope="title"}
How master keys are protected on each platform, per-vault AES-256-GCM keys, upstream encryption and rotation.
:::

:::card[Backup And Recovery]{href="/vaults/backup-and-recovery" linkScope="title"}
A recovery set that actually restores: database, state, configuration, key and secret exports.
:::

:::card[Cost Control]{href="/cost-control" linkScope="title"}
Request budgets and price budgets that stop S3/R2 work before it runs up a bill.
:::

:::card[Mirrored Vaults]{href="/mirroring" linkScope="title"}
Link a second server and keep a full, encrypted copy of a vault there that can take over.
:::

:::card[Server Health]{href="/admin/health" linkScope="title"}
What the server reports as wrong, where to look, and how to acknowledge or silence it.
:::

:::card[File Recovery]{href="/vaults/recovery" linkScope="title"}
Snapshots, local versions and provider versions, and how to restore from them.
:::

:::

## Administration And Reference

- [Administration](/admin): [Users, Groups And Roles](/admin/users-groups-roles), [Multi-Factor Sign-In](/admin/mfa), [Paired Devices](/admin/devices), [Server Health](/admin/health), [Audit Trail](/admin/audit-trail), [Operator Emails](/admin/operator-emails), [AI Agents And MCP](/admin/mcp-and-agents), [Linked Servers And Mirrored Vaults](/mirroring).
- Reference: [Command Reference](/cli/command-reference), [Configuration](/reference/configuration), [Runtime Paths](/reference/runtime-paths), [Platform Comparison](/reference/platforms).
- For client implementers: [WebSocket Protocol](/reference/ws-protocol), [Transfer Protocol](/reference/transfer-protocol), [Device Approvals](/reference/device-approvals).
- When something breaks: [Linux Troubleshooting](/linux/troubleshooting), [macOS Troubleshooting](/macos/troubleshooting), then [General Troubleshooting](/troubleshooting/general-troubleshooting) for vaults, sync, previews, shares and costs.

## What Ships Today

| Area | Status |
| --- | --- |
| Linux (amd64, APT): daemon, web console, CLI, FUSE mount, TPM2 sealing, nginx integration | Production |
| Encrypted local and S3/R2 vaults, sync, cost controls, RBAC, sharing, S3 gateway | Production, on both platforms |
| macOS (Apple Silicon): installer package, Homebrew cask, launchd, bundled PostgreSQL, Secure Enclave key sealing, `vh setup caddy` | Production (see [what is not supported yet](/macos#not-yet-supported)) |
| `vh fs` file transfers and file operations over the CLI socket | Production, on both platforms (the CLI file path on macOS) |
| Linked servers and mirrored vaults | Shipped in 1.27.1 |
| Hardware video encoding in `vaulthalla-preview-media` | Detected, not yet validated on real GPUs |
| Finder access on macOS through Vaulthalla Desktop (the server never mounts on macOS), an Apple-signed package | Planned, not shipped |

These docs describe what the installed product does. Anything planned is labeled as such.
