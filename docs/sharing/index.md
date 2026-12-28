---
title: Sharing
description: Create and manage Vaulthalla public or email-validated share links with scoped file operations.
order: 400
status: published
tags:
  - sharing
  - web
  - access
---

# Sharing

Vaulthalla shares expose selected file or directory access through scoped links. A share can be public or email-validated, and it only grants the operations included in the selected share role.

To send somebody a selection of files as a single download, without letting them browse, see [Gifts](/sharing/gifts).

## Quick answer: share a file or folder

:::steps

### Open the share dialog

In **Files**, select a file or folder and choose **Share link…**.

### Choose who and what

Pick the access mode (public or email-validated), a preset or custom role, recipient rules and an expiry. See [Link Options](#link-options).

### Copy the URL now

Vaulthalla shows the URL only at creation or rotation. If you lose it, rotate the share to get a new one.

:::

Email-validated links need [operator email](/admin/operator-emails) set up first.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Link Options

::docs-table[Share link options]{kind="generic"}
| Option | Choices | Notes |
| --- | --- | --- |
| Access mode | Public, or email-validated | See [Share Types](#share-types). |
| Preset or role | **Browse & download**, **Download only**, **Upload dropbox**, or a custom role | See [Presets](#presets). |
| Recipients | The addresses allowed to open an email-validated link | Not used by public links. |
| Stops working | A date and time, or never | The share dialog starts with 30 days from now. Move the date, or clear it for a link that works until you revoke it. Links made through the share API without a date never end. |
| Download limit (`max_downloads`) | A number of downloads | Set through the share API only; the console's dialog sets an expiry but no download limit. See [Download Counting And Limits](#download-counting-and-limits). |
| Upload limits | Maximum upload size, file count, MIME types and extensions | Checked when an upload begins. Share uploads only create files; they never replace an existing one. |

## Share Types

::docs-table[Access modes]{kind="generic"}
| Access mode | Behavior |
| --- | --- |
| Public | Anyone with the link can use the share within its allowed operations. |
| Email-validated | Only the addresses you list can open the link. A visitor enters their address, and Vaulthalla emails a 6-digit code to it if it's on the list; the code works once and expires after 15 minutes. |

Email validation limits a link to named people. It needs [operator email](/admin/operator-emails) to be set up: without it, Vaulthalla refuses to create email-validated links, and existing ones tell visitors that email isn't available. Every address a visitor enters gets the same reply, whether or not it's on the list, so the link can't be used to find out who it was shared with. The email contains only the code: no file, folder or link name.

## Presets

::docs-table[Share presets]{kind="generic"}
| Preset | What recipients can do | Operations |
| --- | --- | --- |
| **Browse & download** | Open folders, preview and download. | details, browse (folders only), preview, download |
| **Download only** | See the name and download it with one button. No list of files and no previews; a folder arrives as one ZIP. | details, download (and browse, for a folder) |
| **Upload dropbox** | Drop files in. They can't see what's already there. Folders only. | upload |
| Custom role | An operator-selected operation set. | Any of the operations below |

The operation bits are:

::docs-table[Share operations]{kind="terms"}
| Operation | Meaning |
| --- | --- |
| `metadata` | See the item's details. |
| `list` | Browse a folder. |
| `preview` | Server-rendered JPEG previews. See [Preview Versus Download](#preview-versus-download). |
| `download` | The original bytes. |
| `upload` | Upload files into the shared folder. |
| `mkdir` | Create folders. |
| `overwrite` | Replace existing files. |

## Turning Sharing Off

Operators control which links work with the `sharing` section of [`config.yaml`](/reference/configuration), or **Settings › Sharing** in the web console (super admins):

```yaml
sharing:
  enabled: true
  enable_anonymous: true
  enable_email_validated: true
```

::docs-table[Sharing switches]{kind="generic"}
| Key | Turns off |
| --- | --- |
| `enabled` | Every share link. |
| `enable_anonymous` | Public links (anyone with the URL). |
| `enable_email_validated` | Email-validated links. |

A switch that is off refuses new links of that kind, and links already handed out stop opening, previewing, downloading and accepting uploads; recipients see that sharing is disabled on this server. Nothing is deleted: the links come back when the switch is turned on again. Share owners can still list, revoke and rotate their links while sharing is off. Console changes apply at once; edits to `config.yaml` apply after restarting the daemon (`sudo systemctl restart vaulthalla` on Linux, `sudo launchctl kickstart -k system/sh.vaulthalla.server` on macOS).

Older configuration files name `enable_email_validated` `enable_public_links`. That name is still read (the daemon logs a deprecation warning at startup); rename it when convenient. If both are present, `enable_email_validated` wins.

## Create A Share

In the web filesystem browser, select a file or directory and open the share action. Choose the access mode, preset or custom role, recipient rules, and expiration or limits where available.

After creation, copy the generated URL immediately.

:::callout[Share URLs are shown only at create or rotate time]{variant="warning"}
Vaulthalla intentionally displays public share URLs only immediately after creation or rotation. If the URL is lost, rotate the share to generate a new one.
:::

## Direct Download Links

A direct download link downloads the file as soon as it's opened: no Vaulthalla page, no sign-in. In **Files**, right-click a file or folder, choose **Download link…**, pick how long it should work, and copy it. A folder downloads as a ZIP.

```text
https://vault.example.com/download/link?t=vhs_…
```

It's an ordinary public share link in another form: it appears under **Shares** with its download count, can be revoked or rotated there, and stops working when it expires. Creating a **Download only** or **Browse & download** public link in the share dialog shows its direct link too. The button on the page of a public **Download only** link uses the same address.

- Anyone who has the link can download until it expires or is revoked. The token in it is a 256-bit random secret, so it can't be guessed.
- A link that's expired, revoked or wrong gives the same answer, so it says nothing about what exists.
- Chat apps that preview links may fetch the file themselves. Where that matters, limit a link by time rather than by `max_downloads`.
- The token is in the query string, which the packaged nginx site never writes to its access log. If you run your own reverse proxy, make sure it doesn't log query strings for `/download/link`.
- Email-validated links have no direct link: the recipient has to confirm their address first.

## Manage Shares

Use the **Shares** page to review active shares, rotate URLs, disable access, or inspect share metadata. Each link shows its opens, downloads and uploads. Public links should be rotated if they were sent to the wrong recipient or exposed in an untrusted place.

## Share-Mode Filesystem

When a recipient opens a share link, the web console switches into share mode. Only the share's allowed operations are available. For example, a download-only share should not expose upload or mkdir actions.

## Preview Versus Download

`preview` and `download` are separate operations, and the server enforces the difference on every request:

::docs-table[Preview versus download]{kind="generic"}
| Operation | What recipients receive |
| --- | --- |
| `preview` | Lossy, server-rendered JPEGs only: image previews, PDF pages and thumbnails. Never the original bytes. |
| `download` | Original bytes: file downloads, SVG/WebP and other images shown as they are, video and audio playback, 3D models (including STEP models converted by the server), and text and Markdown views. |

A preview-only link is therefore safe for "look but don't take" sharing of photos and documents, but recipients can't play media, open 3D models or read text files through it; the web console tells them the link's permissions don't allow it. To let recipients play or view those, include `download` (the **Browse & download** preset does).

[File Previews](/web-console/previews) shows what each file type looks like in the browser.

## Interrupted Downloads

A download from a direct link, or from the page of a public **Download only** link, continues where it stopped when it breaks off, also after the server restarted or the page was closed: a single file and a folder ZIP alike. Browsers do this by themselves or with **Resume** in their download list. On a command line:

```bash
curl -C - -o recordings.zip 'https://vault.example.com/download/link?t=vhs_…'
```

- **Email-validated and Browse & download links** tie a download to the visitor's open page. While it stays connected, a download continues too. Once the connection was lost (the page was closed, the computer slept, the server restarted), **Resume** is refused and the browser starts over. For something large, use a public **Download only** link or a [gift](/sharing/gifts).
- **Same content only.** Each answer carries an `ETag` that changes when anything in the ZIP changes: a file's content, a name, a time, an item added or removed. Browsers send it back, and get the whole new ZIP instead of a mix of two. `curl -C -` doesn't check: add `-H 'If-Match: "…"'` with the `ETag` of the first answer, or compare the size.
- **Not counted again.** Continuing within a day of the last byte belongs to the same download, for `max_downloads` too. The recipient's address and browser have to be the same.
- **It may pause near the end.** A ZIP holds a checksum of every file in it. The server remembers those of the files it has sent, across restarts for files from 64 MiB. Whatever it doesn't know, it reads again while the rest is being sent, and the download waits if that takes longer. For a vault whose files are only in a bucket, that means downloading them from the bucket again.
- **Revoking ends it.** Revoking, disabling or rotating a link, or switching sharing off, also stops the downloads that are running, within seconds. A link that merely expires lets them finish, but an interrupted one can't be continued then.

Rights are looked up when a download starts and each time it continues.

## Download Counting And Limits

Share access is recorded once per **logical** access, not per HTTP request: one audit event per share session, file version and kind of access (viewing in the browser, downloading, a server conversion, or a preview) within 30 minutes. Every access that needs `download` also uses one unit of the link's download count, including playing a video or viewing a text file in the browser; previews never do. Playing and seeking through a video issues many small range requests, and those count once; the `HEAD` checks the console makes before a download don't count at all. Downloading a folder as a ZIP counts once, however many files it holds. Changing the file starts a new count for it.

A link's `max_downloads` limit, when one is set through the share API, is enforced atomically: the download that would exceed it is refused with "This link's download limit was reached", and the refusal is audited.

## Editing

Share links never edit files in place. Text editing in the preview sheet is a console feature for signed-in users with **Overwrite** permission; share recipients get a read-only view (with `download`). Uploads into a share follow the link's `upload` and `overwrite` operations as before.

## Operator Email Dependency

Email-validated shares send their verification codes through the operator email provider (Resend or SES). When email isn't enabled, creating an email-validated link, or switching a link to it, fails with `share_email_unavailable`. If a code can't be sent, the failure goes to the server log and the share audit (`share_email_delivery_failed`); the visitor can ask for a new code. Before relying on email-validated links, check:

```bash
vh email doctor
vh email test --dry-run
vh email test --send --to ops@example.com
```

## Security Practices

- Prefer email validation for sensitive shares, with operator email set up and tested.
- Scope shares to the narrowest file or directory.
- Use download-only links when browsing is not needed.
- Rotate public URLs after accidental exposure.
- Disable old shares instead of leaving stale access in place.
- Review vault roles before creating a share on behalf of another user.

:::related
- [Operator Emails](/admin/operator-emails) Set up the provider that email-validated links need.
- [File Previews](/web-console/previews) What each file type looks like to a recipient.
- [Uploads](/web-console/uploads) How share uploads work and their limits.
- [Users, Groups And Roles](/admin/users-groups-roles) The `vault.fs.files.share.*` permissions that allow creating links.
:::
