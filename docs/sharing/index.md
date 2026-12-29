---
title: Sharing
description: Give somebody a file or folder with a link, as a plain download, to browse, or to upload into. For anyone, or only for people you name.
order: 400
status: published
tags:
  - sharing
  - web
  - access
---

# Sharing

A share link gives somebody one file or folder of a vault. You choose what they get: just the download, a page to browse, or a place to upload to. And you choose who can open it: anyone with the link, or only the people you name.

To send several things at once, or a message with them, make a [gift](/sharing/gifts).

## Quick answer: share a file or folder

:::steps

### Open the share dialog

In **Files**, select a file or folder and choose **Share link…**.

### Choose what they get, and who can open it

A file starts with **Just the download**, a folder with **Browse and download**. Below that, choose **Anyone with the link** or **Only people I name**. The dialog says in one sentence what happens when somebody opens the link.

### Copy the link now

There is one address, the right one for what you chose. Vaulthalla shows it only now. If you lose it, choose **Replace link…** to get a new one.

:::

Naming people needs [operator email](/admin/operator-emails) set up first.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Link Options

::docs-table[Share link options]{kind="generic"}
| Option | Choices | Notes |
| --- | --- | --- |
| What do they get? | **Just the download**, **Browse and download** or **Let people upload** | See [What They Get](#what-they-get). |
| Who can open it? | **Anyone with the link** or **Only people I name** | See [Who Can Open It](#who-can-open-it). |
| Stops working | A date and time, or never | Starts with 30 days from now. Move the date, or choose **Never** for a link that works until you revoke it. Links made through the share API without a date never end. |
| Number of downloads | A number, or no limit | See [Download Counting And Limits](#download-counting-and-limits). |
| Share through | An address of this server, or of a linked server that hands out its links | See [Where Links Open](#where-links-open). |
| More options | The name on the page, and the role | The role fits what you chose. Another one can allow less. |
| Upload limits (share API only) | Maximum upload size, file count, MIME types and extensions | None unless you set them. Checked when an upload begins; the page says why it doesn't take a file. Share uploads only create files; they never replace an existing one. |

## Who Can Open It

::docs-table[Who can open a link]{kind="generic"}
| Choice | Behavior |
| --- | --- |
| **Anyone with the link** | Whoever has the link can use it, also when somebody passes it on. |
| **Only people I name** | Only the addresses you list can open the link. You can paste several at once; they all get the same link. A visitor enters their address, and Vaulthalla emails a 6-digit code to it if it's on the list; the code works once and expires after 15 minutes. |

Whoever confirmed their address stays let in for as long as the browser tab is open. You can add people and take them off later, with **Change…** on the link. Taking somebody off, or naming people on a link that was open to anyone, ends everybody's visit and the downloads that are running: whoever is still listed confirms their address again.

Naming people needs [operator email](/admin/operator-emails) to be set up: without it, Vaulthalla refuses to create email-validated links, and existing ones tell visitors that email isn't available. Every address a visitor enters gets the same reply, whether or not it's on the list, so the link can't be used to find out who it was shared with. The email contains only the code: no file, folder or link name.

## What They Get

::docs-table[What a link gives]{kind="generic"}
| Choice | What people can do | Operations |
| --- | --- | --- |
| **Just the download** | Download the file, or the folder as one ZIP. No list of files and no previews. | details, download (and browse, for a folder) |
| **Browse and download** | Open folders, preview and download. For a single file: a page that shows it. | details, browse (folders only), preview, download |
| **Let people upload** | Drop files in. They can't see what's already there. Folders only. | upload |
| Another role, under **More options** | What the role allows of the above. | Any of the operations below |

**Just the download** starts as soon as somebody opens the link: there is no page in between. If you named people, they first confirm their address, and then it starts.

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

## Where Links Open

A link starts with an address. Whoever you send it to has to be able to reach it.

**Your server has a public address.** Set it once, under **Settings › Sharing › Public addresses** (super admins) or in
[`config.yaml`](/reference/configuration):

```yaml
sharing:
  public_urls:
    - https://files.example.com
```

New links and gifts then start with it, wherever you make them: in the web console at an address in your network, or in Vaulthalla
Desktop. If your server can be reached at several addresses, list them all. The first is the one links start with, and for each link you can
choose another under **Share through**. A link keeps the address it was sent with, also when you change the list. If only links should be
reachable from outside, see [Let Only Links Through](/https#let-only-links-through).

**It has none, but a linked server does.** That one can hand out your links and gifts: a [Proxy Mirror](/mirroring/proxy-mirror). Its addresses
are under **Share through** too, and one of them is already chosen when your own server has no public address. Every kind of link can go through it.
It may have [a quota](/mirroring/proxy-mirror#a-quota-on-the-public-server); the menu says when what you share doesn't fit.

**Neither.** The link has the address you are using at the moment. In a home network, only people in it can open the link; the dialog
says so.

Before you copy a link, the server asks its address over the internet and says whether the link opens there:

::docs-table[What the check says]{kind="generic"}
| It says | What that means |
| --- | --- |
| Links open at the address | The address leads to this server. |
| Links open there from inside your network | In your network, the name leads to a private address. The server can't see whether it also works from outside. Try a link with a phone that isn't on your Wi-Fi. |
| The server can't reach its own address | Nothing answers, or your router doesn't let the server reach itself from inside, which is common. Try a link with a phone that isn't on your Wi-Fi. |
| Something else answers | A router's page or another site, or a proxy that doesn't pass on `/download/link`. |
| The certificate isn't valid | Browsers warn people before the link opens. |
| The linked server isn't connected | Links open again once the two servers reach each other. |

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

## Links That Just Download

A link with **Just the download** for **Anyone with the link** has the download's own address: no Vaulthalla page, no sign-in. A folder downloads as a ZIP.

```text
https://vault.example.com/download/link?t=vhs_…
```

It's a share link like any other: it appears under **Shares** with its downloads, can be changed, replaced or revoked there, and stops working when its time is up. If you later name people on it, its address leads to the page where they confirm theirs, so nobody needs a new link.

- Anyone who has the link can download until it expires or is revoked. The token in it is a 256-bit random secret, so it can't be guessed.
- A link that's expired, revoked or wrong gives the same answer, so it says nothing about what exists.
- Chat apps that preview links may fetch the file themselves. Where that matters, limit a link by time rather than by its number of downloads.
- The token is in the query string, which the packaged nginx site never writes to its access log. If you run your own reverse proxy, make sure it doesn't log query strings for `/download/link`.
- For named people the address leads to a page: they have to confirm theirs before the download starts.

## Manage Links

**Shares** lists every link: what it gives, who can open it, how often it was used and until when it works. The menu of a link has:

- **Change…** What they get, who can open it, its end and its number of downloads. The address stays the same.
- **Replace link…** A new address with the same settings. The old one stops working at once. Use it when a link went to the wrong person, or when you lost it.
- **Revoke…** The link stops working for good.

A link made with an older version may list people whose address wasn't kept. They can still open it. Changing the list takes them off it, so add the addresses again.

## Share-Mode Filesystem

When a recipient opens a share link, the web console switches into share mode. Only the share's allowed operations are available. For example, a download-only share should not expose upload or mkdir actions.

## Preview Versus Download

`preview` and `download` are separate operations, and the server enforces the difference on every request:

::docs-table[Preview versus download]{kind="generic"}
| Operation | What recipients receive |
| --- | --- |
| `preview` | Lossy, server-rendered JPEGs only: image previews, PDF pages and thumbnails. Never the original bytes. |
| `download` | Original bytes: file downloads, SVG/WebP and other images shown as they are, video and audio playback, 3D models (including STEP models converted by the server), and text and Markdown views. |

A preview-only link is therefore safe for "look but don't take" sharing of photos and documents, but recipients can't play media, open 3D models or read text files through it; the web console tells them the link's permissions don't allow it. To let recipients play or view those, include `download` (**Browse and download** does).

[File Previews](/web-console/previews) shows what each file type looks like in the browser.

## Interrupted Downloads

A download from a link with **Just the download** continues where it stopped when it breaks off, also after the server restarted or the page was closed: a single file and a folder ZIP alike, for anyone or for named people. Browsers do this by themselves or with **Resume** in their download list. On a command line:

```bash
curl -C - -o recordings.zip 'https://vault.example.com/download/link?t=vhs_…'
```

- **Browse and download links** tie a download to the visitor's open page. While it stays connected, a download continues too. Once the connection was lost (the page was closed, the computer slept, the server restarted), **Resume** is refused and the browser starts over. For something large, choose **Just the download** or a [gift](/sharing/gifts).
- **Same content only.** Each answer carries an `ETag` that changes when anything in the ZIP changes: a file's content, a name, a time, an item added or removed. Browsers send it back, and get the whole new ZIP instead of a mix of two. `curl -C -` doesn't check: add `-H 'If-Match: "…"'` with the `ETag` of the first answer, or compare the size.
- **Not counted again.** Continuing belongs to the same download, for `max_downloads` too, as long as the link works. From another network it has to be the same browser, or the same confirmed address, and go on about where the download stopped.
- **Not without end.** What is sent a second time is limited: to the size of the download, or for a small one to ten times that, up to 256 MB. That is far more than interruptions cost. Beyond it, asking again counts as another download.
- **It may pause near the end.** A ZIP holds a checksum of every file in it. The server remembers those of the files it has sent, across restarts for files from 67 MB. Whatever it doesn't know, it reads again while the rest is being sent, and the download waits if that takes longer. For a vault whose files are only in a bucket, that means downloading them from the bucket again.
- **Revoking ends it.** Revoking, disabling or rotating a link, or switching sharing off, also stops the downloads that are running, within seconds. A link that merely expires lets them finish, but an interrupted one can't be continued then.

Rights are looked up when a download starts and each time it continues.

## See Whether It Arrived

**Shares** and **Gifts** show under each link how far its latest download is: how much of it and how fast while it runs, where and when
it stopped, or that it's complete. Select that line for all of a link's downloads, with who it was (the address they confirmed, or
their browser) and why it stopped.

::docs-table[States of a download]{kind="terms"}
| State | Meaning |
| --- | --- |
| Downloading | It's running now. |
| Interrupted | Nobody took anything for half a minute. It goes on where it stopped as soon as they come back, as long as the link works. |
| Complete | Every byte was sent, over however many connections and interruptions. What was sent twice counts once. |

You are told when a download is complete, and when one has been interrupted for half an hour: in the web console, in Vaulthalla
Desktop, and by email if your account has an address and [operator emails](/admin/operator-emails) are on. To switch that off for a
link, clear **Tell me when it was downloaded** when you make or change it.

- On a link for anyone, two people behind the same router with the same browser are shown as one. Name people to tell them apart.
- "Complete" says that everything was sent. For something large, the page of a gift or link tells the recipient how to check the file
  they have: its exact size, and a test of the ZIP.
- Starts, interruptions and ends are in the [audit trail](/admin/audit-trail) as `share.transfer.`, with the bytes sent.
- Files that people view or play on a link's page aren't downloads.

The server keeps the latest 500 downloads of a link, for as long as the link is in the list.

## Download Counting And Limits

Share access is recorded once per **logical** access, not per HTTP request: one audit event per share session, file version and kind of access (viewing in the browser, downloading, a server conversion, or a preview) within 30 minutes. Every access that needs `download` also uses one unit of the link's download count, including playing a video or viewing a text file in the browser; previews never do. Playing and seeking through a video issues many small range requests, and those count once; the `HEAD` checks the console makes before a download don't count at all. Downloading a folder as a ZIP counts once, however many files it holds. Changing the file starts a new count for it.

A link's number of downloads (`max_downloads` in the share API) is enforced atomically: the download that would exceed it is refused with "This link's download limit was reached", and the refusal is audited.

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
- Choose **Just the download** when browsing is not needed.
- Replace a link after accidental exposure.
- Disable old shares instead of leaving stale access in place.
- Review vault roles before creating a share on behalf of another user.

:::related
- [Operator Emails](/admin/operator-emails) Set up the provider that email-validated links need.
- [File Previews](/web-console/previews) What each file type looks like to a recipient.
- [Uploads](/web-console/uploads) How share uploads work and their limits.
- [Users, Groups And Roles](/admin/users-groups-roles) The `vault.fs.files.share.*` permissions that allow creating links.
:::
