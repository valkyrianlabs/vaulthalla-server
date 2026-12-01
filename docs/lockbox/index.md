---
title: Lockbox
navTitle: Lockbox
description: Ask someone outside Vaulthalla for passwords, keys or logins through a one-time link. What they send is sealed in their browser, and only you can open it.
order: 410
status: published
tags:
  - lockbox
  - sharing
  - web
  - security
---

# Lockbox

A **lockbox** is a one-time request for credentials. You choose what to ask for (a login, an API key, database or SSH
access, a Wi-Fi password), Vaulthalla gives you a link, and you send it to the person who has the answer: a client, a
contractor, a colleague without an account. They open it, fill in the form and press **Seal and send**. Their browser
encrypts the answer to a key only you hold, the link stops working, and the server keeps the sealed answer, in memory,
until you open it.

The server never sees the values and holds no key that could open them. Nothing about the answer reaches the database,
backups, logs or the web server's access log.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Send A Request

:::steps

### Start a lockbox

In the web console, open **Lockboxes** (next to **Shares**) and choose **New lockbox**.

### Say what you need

Give it a title (what you are asking for), check **From** (your name, shown to them) and add a short message if it
helps. Add the fields to fill in, or start from a preset: **Website login**, **API key**, **Database**, **SFTP / SSH**
or **Wi-Fi**. Each field has a label, a kind (password and key fields are hidden as they type), an optional hint, and
can be required. Turn on **Let them add fields** for things you didn't think to ask for, and **Let them add a note** for
a free-text note. Choose how long the link works.

### Choose how you will open it

Pick your **passkey** or a **passphrase**. Only that choice can open the answer: see [The Two Openers](#the-two-openers).

### Copy the link now

The console shows the link once, with a short message you can paste into an email or chat. If you lose it, cancel the
lockbox and send a new one.

:::

## What The Person You Ask Sees

The link opens a plain page with your title, your name, your message and the fields. It works in any current browser
over HTTPS, without an account. When they press **Seal and send**, the page encrypts the answer in their browser and
sends only the sealed result; the page then forgets what they typed and the link no longer works. Opening it again says
the request was already answered, withdrawn or expired.

The link carries the key it seals to after a `#`, the part of an address browsers never send to a server, so the
server can't swap the key for one of its own.

## Open The Answer

When the answer arrives, the lockbox shows **Ready to open** in the list, live on every console you have open.

:::steps

### Unlock it

Choose **Open** and use the passkey or passphrase you picked when you created it. A wrong passphrase opens nothing and
fetches nothing.

### Read and copy

Each answer appears under its label. Hidden fields stay masked until you choose **Show**, and every value has a copy
button. Anything they added (extra fields, a note) is listed after.

### Decide what the server keeps

Choose **I've saved these: delete from the server** once you have stored them where they belong, or **Keep on the server
for now** to come back later (until the retention limit). Closing the dialog forgets the values in the browser either
way.

:::

If the question stored on the server is not the one you created, the console refuses to open the answer and says so.
That means someone changed the request on the server: cancel the lockbox and send a new one.

## States

::docs-table[Lockbox states]{#lockbox-states kind="terms"}
| State | Meaning |
| --- | --- |
| Waiting | The link works until it is used or expires. Nothing has been sent yet. |
| Ready to open | The answer arrived, sealed, and waits in memory for you to open it. |
| Opened | You opened it and deleted it from the server. |
| Cancelled | You (or an administrator) cancelled it. The link stopped working and anything sent was wiped. |
| Expired | The link expired unused, or the answer wasn't opened within the retention limit and was wiped. |
| Lost | The server restarted before the answer was opened, so it is gone. Use **Send again**. |

**Send again** on an expired or lost lockbox opens a new request filled in from the old one. Cancel works on a waiting
or ready lockbox; delete removes a finished one from the list.

## The Two Openers

Whoever creates a lockbox opens it, with the key made when it was created.

- **This console.** The browser makes the key and locks it before it reaches the server, with your passkey (when your
  passkey and browser support the WebAuthn PRF extension, as most synced passkeys do in current browsers; otherwise the
  console says so) or with a passphrase of at least 12 characters. The console offers to generate one.
  **Nobody can recover a lost passphrase**, and without it the answer can't be opened. The server keeps the locked key
  so you can open the answer from any browser where your passkey or passphrase works; a passphrase can be guessed
  offline by whoever holds that locked key, so prefer a passkey, or a long generated passphrase.
- **Vaulthalla Desktop** (coming in a Desktop release). The key is made and kept in your Mac's Secure Enclave and never
  leaves it.

:::callout[Why Desktop is the stronger opener]{variant="info"}
The console opens the answer in a page the server sends. A server that was broken into while you open it could serve a
page that leaks the answer. Desktop opens it in the app on your Mac, so the server never has that chance. The same limit
applies to the person you ask while they fill in the form. When you have a paired Mac, the console reminds you that
creating the lockbox in Desktop is the stronger route.
:::

## Memory Only

A sealed answer lives only in the server's memory, in locked memory that is wiped when it is opened and deleted,
cancelled, or past the retention limit. It is never written to the database or to disk.

A restart of the Vaulthalla service (an upgrade, a reboot, a crash) loses every answer that was waiting: those
lockboxes become **Lost**, and you send them again. Waiting lockboxes are unaffected; their links keep working.

## Settings

Lockbox is on by default. These keys live in `config.yaml` (see [Configuration](/reference/configuration)):

::docs-table[Lockbox settings]{#lockbox-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `lockbox.enabled` | `true` | Allow new lockboxes and the public page. Off: nobody can create one or answer one, while existing ones can still be opened, cancelled and deleted. |
| `lockbox.default_expiry_days` | `7` | How long a link works when the creator doesn't choose. |
| `lockbox.max_expiry_days` | `30` | The longest a link may work (1 to 365). |
| `lockbox.sealed_retention_days` | `7` | How long an answer waits to be opened before it is wiped (1 to 90). |
| `lockbox.max_active_per_user` | `100` | Waiting and ready lockboxes one person may have at once. |

The console offers links of 1, 3, 7, 14 or 30 days; when the server allows less, creating the lockbox says so.

## Permission

Lockbox follows the admin role. Super admins hold both bits; no other built-in role holds either.

::docs-table[Lockbox permissions]{#lockbox-permissions kind="terms"}
| Permission | Allows |
| --- | --- |
| `admin.lockbox.use` | Sending lockboxes and opening, cancelling and deleting your own. Shows **Lockboxes** in the console. |
| `admin.lockbox.manage_all` | Listing, cancelling and deleting anyone's lockboxes (the console's **Everyone's** view). It never opens them: only the person who created a lockbox holds its key. |

Grant them in **Roles** (see [Users, Groups And Roles](/admin/users-groups-roles)). AI agents and MCP clients can't use
Lockbox at all.

## Audit

Creating, sealing (with the address it was answered from), opening, deleting from the server, cancelling, expiry and
loss are recorded in the [Audit Trail](/admin/audit-trail) with the lockbox's title. Values never are.
