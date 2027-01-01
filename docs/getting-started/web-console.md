---
title: Web Console
description: Use the Vaulthalla browser console for files, shares, vaults, users, groups, roles, provider credentials, cost control, the S3 gateway, health, notifications, and settings.
order: 30
status: published
tags:
  - web
  - admin
  - operator
---

# Web Console

The Vaulthalla web console is a packaged Next.js application served locally (by `vaulthalla-web.service` on Linux, the `sh.vaulthalla.web` LaunchDaemon on macOS) and normally exposed through the HTTPS proxy that `sudo vh setup nginx` (Linux) or `sudo vh setup caddy` (macOS) configures. Use it to browse and share files, manage vaults, users and roles, and watch server health.

To sign in for the first time, go to [First Login](#first-login).

:::toc[On this page]{depth="3" theme="compact"}
:::

## Access

After HTTPS setup, open the configured hostname:

```text
https://vault.example.com
https://vault.home.arpa
```

The web runtime listens on `127.0.0.1:36968`, and the daemon's WebSocket and HTTP endpoints listen on local ports for the proxy (see [HTTPS And Reverse Proxies](/https)). Operators normally do not connect to those ports directly; on a Mac without HTTPS, `http://127.0.0.1:36968` works on the Mac itself.

To check that the web console and the daemon run:

:::tabs{default="linux" sync="os"}

:::tab[Linux]{value="linux"}
```bash
systemctl status vaulthalla-web.service
systemctl status vaulthalla.service
```
:::

:::tab[macOS]{value="macos"}
```bash
sudo launchctl print system/sh.vaulthalla.web | grep -E 'state|pid'
sudo launchctl print system/sh.vaulthalla.server | grep -E 'state|pid'
```
:::

:::

### HTTP And HTTPS

::docs-table[What a fresh install serves]{kind="generic"}
| Platform | Address | Certificate |
| --- | --- | --- |
| Linux | `https://<host>/` when nginx is installed and active; `http://` on port 80 redirects to it | A self-signed certificate the package generates for the host. Browsers ask you to accept it the first time: compare it with the SHA-256 fingerprint `sudo vh setup nginx` prints (see [The Local Certificate](/https/nginx#the-local-certificate)). |
| macOS | `http://127.0.0.1:36968`, on the Mac itself only | None until you run `sudo vh setup caddy`. |

The session cookie is marked `Secure` only when the browser-facing request arrived over HTTPS, as reported by the local proxy (`X-Forwarded-Proto`), so login works on both.

:::callout[Use a trusted certificate beyond a trusted LAN]{variant="warning"}
The self-signed certificate encrypts the connection, but browsers cannot verify it, so every client has to check its fingerprint. Before exposing the console, give it a certificate browsers trust: `sudo vh setup nginx --domain vault.example.com --certbot` on Linux, `sudo vh setup caddy --domain vault.home.arpa` on macOS. A Linux host behind another TLS terminator can keep plain HTTP with `sudo vh setup nginx --plain-http`.
:::

### First Login

There is no default password. When the service first starts with a new database, it generates a strong password for the web `admin` account (16 random bytes, shown as 32 hex characters), unique to this install, and writes a copy to a root-readable file.

:::steps

### Read the generated password

```bash
sudo cat /var/lib/vaulthalla/super_admin_initial_password                                 # Linux
sudo cat "/Library/Application Support/Vaulthalla/state/super_admin_initial_password"     # macOS
```

### Sign in as admin

Open the console and sign in as `admin` with that password. The session is a normal one; nothing forces you to change the password first. Repeated failed logins are rate-limited per client address and account.

### Change the password (recommended)

Run `vh setup set-super-admin-password` as the local user bound as the Vaulthalla super admin (on Linux see `vh setup assign-admin`; on macOS the installing user is bound), without `sudo`. Changing it from the web console works too. Either way the file is removed.

Or keep the generated password and delete the file (`sudo rm` the path above). Deleting the file doesn't change the password.

:::

Until you do one or the other, the console shows the super admin a warning, and on Linux `vh setup nginx` asks what to do before putting the console behind nginx. The file is written only once: deleting it never makes a new one appear, and upgrades, reinstalls and restarts keep the existing password.

:::details[Upgrading from before 1.8.0]
Installs older than 1.8.0 seeded the same default password everywhere. If `admin` still uses it, the first start of 1.8.0 replaces it with a generated one, writes it to the file above, and ends the account's web sessions. Passwords you set yourself are not touched.
:::

## Setup Guide

The first super admin who signs in to a new server is led through a guide: 14 questions, one at a time, about what happens to deleted files and vaults, who can get in, cost and disk space, the first vault, and what to do in case the server breaks. Each question says what the setting does, what is set now, what is recommended and what people often don't expect.

- **Continue** saves that one answer at once. An answer changes only the setting it is about in `config.yaml`; the price warning, earlier versions of files and the vault itself are kept outside that file.
- **Finish later** keeps your place, for every super admin of the server. A line at the top of the console leads back.
- **Use recommended settings** fills in what nobody has answered yet. It doesn't lower a protection that is already on, doesn't create a vault, and leaves the key backup on the list.
- The last page shows what is still open (key backup, a copy of the server elsewhere, email), what is set, and a few limits worth knowing.

Before it sets a shorter time for the [trash](/vaults/trash), the guide says how many files would go for good, and asks.

A server that was in use before the guide existed gets one line that offers it. Opened there, the guide starts with your own settings chosen, so going through it without changing anything leaves the server as it is. A value of your own that the guide doesn't offer, such as 6 hours, is shown and stays. Later, open it with **Settings → Change something step by step → Go through the whole guide again**.

In a terminal, [`vh setup guide`](/cli/setup#vh-setup-guide) asks the same questions. Only super admins see the guide. Settings ask for the usual [confirmation that it's you](/admin/mfa#step-up-confirmation). A server on a Mac can't write its `config.yaml`, so there the guide shows the settings but can't save them.

## Change Something Step by Step

The Settings page has every setting. If you'd rather be asked, choose **Change something step by step** at its top. It asks one question at a time:

1. What would you like to change? Pick a line, or type a word such as `trash`, `logout` or `price` to go straight to the setting.
2. Which part, and for which vaults, where a vault can have its own value. Each line shows what is set now, and a question with only one answer is skipped.
3. The choices, as in the setup guide, with what is set and what is recommended.
4. What it changes: the old value, the new one, and what happens because of it, such as how many files in the trash would go sooner. Nothing is saved before you choose **Save**.

**Back** goes one question back. Your answers stay on top as one sentence, and each part of it leads back to its question. After saving, **Undo** sets what was set before, unless files go for good because of the change or somebody has changed the setting since. The number keys, the arrow keys, Enter and Escape work throughout.

**Just one vault** covers what a vault can have of its own: how long its trash keeps files, earlier versions, where its files are stored, and, where others can write to its bucket, who wins in a conflict. A bucket is still added on the vault's own settings page, which opens from there.

The same people can use it as the Settings page, super admins, with the same confirmations. In a terminal, use [`vh setup change`](/cli/setup#vh-setup-change).

## Main Areas

One sidebar groups the console. It only shows the areas your role can use:

::docs-table[Sidebar sections]{kind="generic"}
| Section | Pages |
|---|---|
| (top) | **Files**, **Shares**, **Vaults**, **Sync** (running syncs and how complete each copy is, once a vault has a bucket) |
| Access | **Users**, **Groups**, **Roles** (admin and vault roles in one list) |
| Storage & cost | **Provider credentials** (S3/R2 API keys), **Cost control**, **S3 gateway** |
| System | **Health** (runtime, filesystem, storage, database and activity), **Notifications** (operator email), **Settings** |

Press `⌘K` (`Ctrl+K`) anywhere to find a page, a setting, a vault, a user, a group or a share link, or to start something: a new vault, a gift, an invitation, a link to another server. A few letters are enough. `Enter` opens the choice, `⌘Enter` (`Ctrl+Enter`) opens it in a new tab. Before you type, the places you opened last come first. Your account menu (top right) opens **Your account**, where you change your own password. Older console addresses such as `/dashboard`, `/api-keys`, `/pricing-budget` and `/operator-email` redirect to their new pages.

## Files

**Files** browses your vaults through Vaulthalla permissions (the same tree as `/mnt/vaulthalla`). The vault switcher sits next to the folder path, and the path is part of the address, so back, refresh and links to a folder work.

- **Upload** with the Upload button (files or a whole folder), or drop files and folders anywhere on the page.
- Open a folder or preview a file by double-clicking it or pressing Enter. Each row has a `⋯` menu, and right-click opens the same menu: download (folders download as a zip), share, rename, move to, copy to and delete. Deleting always asks first.
- Copying a folder copies everything in it, and the copies open right away. Copying needs permission to copy and download what you copy and to create it where it lands, and it is refused if the vault's quota can't hold it.
- Deleting a file leaves its folder in place, even when the folder ends up empty, here and in `/mnt/vaulthalla`. Delete a folder to remove it.
- Keyboard: arrow keys move, Shift/Ctrl extend the selection, Ctrl+A selects all, F2 renames, Delete deletes, Backspace goes up a folder.
- The preview sheet shows images, PDFs (every page), video and audio with seeking, 3D models (GLB, glTF, STL, OBJ, and STEP with the optional CAD helper) and text or Markdown, which you can also edit and save in place. See [File Previews](/web-console/previews).
- The transfers indicator in the top bar shows progress, speed and time left. Uploads can be cancelled, briefly interrupted files are retried, and the browser warns before you close a tab mid-upload. On current servers uploads resume where they stopped, even after a reload: see [Uploads](/web-console/uploads). File downloads stream at any size; a download the server refuses (for example for missing permission) is reported there instead of replacing the page.

The actions offered depend on your role; the daemon enforces every permission.

People who open a share link see the same file browser, limited to the operations the link grants (for example browse and download). A preview-only link shows image and PDF previews only; video, audio, 3D models and text need a link that allows downloads. An **Upload dropbox** link shows only an upload area: recipients can send files into the folder but can't see what's already there.

## Vaults

**Vaults** lists every vault you can manage with its storage, owner, usage and status. **New vault** creates a local or S3-compatible vault. Opening a vault shows its tabs:

::docs-table[Vault tabs]{kind="generic"}
| Tab | Shows |
| --- | --- |
| **Overview** | Capacity, sync health, activity, recovery readiness, security, share links, retention, cost and trends, as reported by the daemon. |
| **Access** | Who has which vault role (users and groups): assign, change or remove a role, and path-scoped permission overrides. |
| **Shares** | The vault's share links. |
| **Sync & cost** | The S3 sync policy and request guardrails, and a summary of the vault's price budget. |
| **Gateway** | S3 gateway bucket bindings for this vault. |
| **Settings** | Name, description, quota, owner, slug and FUSE name, and deleting the vault (see below). |

In **Settings**, **Bucket** gives a local vault a bucket, follows the upload, aborts or resumes it, and detaches the bucket from an S3/R2 vault again. An encrypted vault can get more buckets there, each with a full copy of its files: the panel shows the cost before anything is sent, follows how each bucket fills, and pauses, changes or removes one ([Attaching A Bucket To A Local Vault](/vaults/s3-r2-vaults#attaching-a-bucket-to-a-local-vault), [Detaching A Bucket From A Vault](/vaults/s3-r2-vaults#detaching-a-bucket-from-a-vault), [Several Buckets For One Vault](/vaults/s3-r2-vaults#several-buckets-for-one-vault)). Attaching, detaching, adding, removing and aborting ask for a step-up confirmation. Deleting a vault removes it from Vaulthalla; the data on disk or in the bucket is left in place.

For S3-compatible vaults, creation asks for:

- Provider credential.
- Bucket.
- Storage tier or storage class.
- Sync strategy: `hybrid`, `cache`, or `mirror`.
- Conflict policy.
- Sync interval.
- Upstream encryption.
- Request budget preset or custom request limits.
- Maximum remote index age.

The form defaults new S3 vaults toward bounded behavior: cache-style sync, upstream encryption enabled, balanced request budgeting, and a finite remote-index freshness window.

## Health

**Health** answers one question first: is anything wrong, and what. The overview lists what needs attention, then one row for each check (Runtime, Filesystem, Storage, Database, Operations, Sync and Cost) with its state and, where there is one, its trend over the last 24 hours. Select a finding for the details. **Pin a trend** keeps up to three charts on the page, for your account. Runtime, Filesystem, Storage, Database and Activity have a page each: what matters in a sentence, a few figures, the findings about it, and every other reading in sections you open.

Select any trend to see it large, for the last hour, 24 hours, 7 days or 30 days, with exact values, the times nothing was recorded, and a second metric below it to compare. The moments findings about it opened and cleared are marked on the line; how far back depends on the server version. The address keeps what you look at, so you can send it as a link.

Severity always comes from the daemon: when a value isn't measured, or the daemon can't be reached, the console says "not available" or "unknown" rather than showing it as healthy. The badge in the top bar shows the overall status.

For what each finding means and what to do about it, see [Server Health](/admin/health).

Health and the top-bar badge need the `admin.stats.view` admin permission. The built-in `admin`, `auditor`, `platform_operator` and `super_admin` roles have it; grant it to another role in **Roles** (Health and stats) or with `vh role admin update <role> --allow-stats-view`. A vault's own statistics on its **Overview** tab don't need it: they are shown to the vault's owner and to admins whose role can view that vault's statistics (`admin.vaults.*.view_stats`).

## Cost Control

**Cost control** manages price budgets. Use it to set global, provider-level, or vault-level policies; review status and ledger entries; and handle approved overrides. Request budgets for a specific S3/R2 vault are configured on the vault sync policy and are covered in [Request Budgets](/cost-control/request-budgets).

## S3 Gateway

**S3 gateway** manages downstream S3-compatible access. Credential creation chooses the effective principal from a relational user selector when the actor has `admin.s3_gateway.assign_principal`; users without that permission see their own principal only.

Gateway authorization is RBAC-native. `user_access` credentials inherit the principal user's Vaulthalla RBAC without gateway role rows. `vault_allowlist` credentials are managed through selected vaults, default vault roles, role exceptions, and path overrides in the credential role editor. Boolean scope flags are CLI/API shorthand only and are not the web-console policy model.

## Notifications

Use **Notifications** (operator email) to configure provider credentials, run dry-run and send tests, inspect delivery history, and confirm notification routing. See [Operator Emails](/admin/operator-emails).

## Troubleshooting Access

Check the web service, the daemon and, if you use it, nginx:

:::tabs{default="linux" sync="os"}

:::tab[Linux]{value="linux"}
```bash
systemctl status vaulthalla-web.service
journalctl -fu vaulthalla-web.service
systemctl status vaulthalla.service
journalctl -fu vaulthalla.service
sudo nginx -t
```
:::

:::tab[macOS]{value="macos"}
```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:36968/
sudo launchctl print system/sh.vaulthalla.web | grep -E 'state|last exit'
sudo tail -n 40 /Library/Logs/Vaulthalla/web.log
```

More: [The Web Console Doesn't Load](/macos/troubleshooting#the-web-console-doesnt-load).
:::

:::

::docs-table[Console problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| The console says it can't reach the server | The daemon is down or restarting, or the WebSocket proxy path (`/ws`) is wrong. | Check the daemon with the commands above. The page reconnects on its own once the daemon is back. |
| Login succeeds but a page shows an error | A fault in the core daemon. | Read the daemon log first. |
| Previews or downloads fail | The preview endpoint proxy, or the vault role doesn't allow it. | Check the proxy routes for `/preview`, `/download` and `/upload`, and the vault permissions. See [General Troubleshooting](/troubleshooting/general-troubleshooting#previews-and-media). |

:::related
- [HTTPS And Reverse Proxies](/https) Serve the console over HTTPS.
- [File Previews](/web-console/previews) What the preview sheet can show.
- [Uploads](/web-console/uploads) Resumable uploads and proxy limits.
- [Operator Emails](/admin/operator-emails) Notification routing and delivery history.
- [Server Health](/admin/health) Health findings and what to do about them.
:::
