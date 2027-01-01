---
title: Proxy Mirror
navTitle: Proxy Mirror
description: Let a linked server with a public address hand out the links and gifts of a server that nobody can reach from outside. Nothing is stored on it.
order: 286
status: published
tags:
  - mirroring
  - linked-servers
  - sharing
---

# Proxy Mirror

A server at home has the files, but nobody can reach it from outside. A small server on the internet has a public address, but
no room for the files. Link the two, and the public one can hand out the [links](/sharing) and [gifts](/sharing/gifts) of the one at
home. That is a **Proxy Mirror**.

The download passes through the public server while somebody saves it. Nothing is stored there, no vault appears there, and you open no
port at home: the server with the files makes every connection. Any two linked servers can do this, in either direction, on Linux and
on a Mac.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Not The Other Two Mirrors

::docs-table[Three things with a similar name]{kind="generic"}
| | Proxy Mirror | [Mirrored vault](/mirroring/mirroring-a-vault) | [Vault with a bucket](/vaults/sync) |
| --- | --- | --- | --- |
| What it is for | People outside open your links at another server's address | A second server has the vault too, and can take over | The files also are, or only are, with a storage provider |
| What the other side stores | Nothing | A full encrypted copy | The vault's files |
| When your server is off | Links don't open until it is back | The copy goes on | Nothing is served; the files stay in the bucket |

Links in the third kind of vault, and in a mirrored one, can go through a Proxy Mirror like any other.

## Switch It On

You need a super admin on each server and a [full-trust link](/mirroring/linking-servers) between them. Both servers have to agree,
because each takes a risk of its own. Switching it on at one of them asks the other.

:::steps

### Say where people reach the public server

On the public server, add its address under **Settings › Sharing › Public addresses**. If it has several, add them all: whoever shares can
pick one. See [Where Links Open](/sharing#where-links-open).

### Allow it on the server with the files

Under **Linked servers**, open the row of the public server, choose **Proxy Mirror**, and switch on **… may hand out this server's
links**. Or:

```bash
vh peer proxy-mirror <public> --allow on
```

### Answer on the public server

Under **Linked servers** there, a card now asks whether it should hand out the other server's links. Choose **Allow**. Or:

```bash
vh peer proxy-mirror <home> --serve on
```

:::

The order doesn't matter: you can also begin on the public server. **Not now** declines, until the other server asks again. When you
[link two servers](/mirroring/linking-servers), you can switch it on in the same step.

Without options, `vh peer proxy-mirror <server>` shows how things are.

## Share Something Through It

When you make a link or wrap up a gift, **Share through** lists every address it can have, grouped by server:

- **This server**, with each of its public addresses, or **Only in your network** when it has none.
- Each linked server that hands out your links, with each of its addresses. One that can't be used right now is grey and says why.

It starts with what you chose last, or with the first address people can reach.

```bash
vh share servers                                            # where links can open
vh share create photos /trip.zip --through files.example.com
```

Every kind of link can go through: gifts, links that are just the download, links to browse a folder with its previews, and links to
upload into one. The people who open them see the same page as on your own server.

**You can move a link** to another address later: **Change…** on the link or gift, or `vh share move`. It gets a new link, which you send
again, and the old one stops working.

How far a download is, and whether it was complete, is shown on the server that has the files: it sends them. A link for people you name
works too: they confirm their address on the public server's page. An upload goes straight into your vault, and none of it is kept on the
way.

The server with the files has to be on and connected while somebody uses the link. If it isn't, the page says that the files can't be
reached at the moment and that the link still works. It never shows an empty folder instead. A download that breaks off can be continued,
and an upload goes on by itself when the page is still open.

:::callout[It passes the public server's line twice]{variant="info"}
Every file comes in from your server and goes out to whoever opens the link. A download of 100 GB is 200 GB of traffic for the public server,
which matters where its provider counts traffic. It can [set a quota](#a-quota-on-the-public-server).
:::

## Who May Share This Way

Sharing files this way takes a permission of its own, on top of the one to share by link. The files pass through the other server's
memory decrypted, and whoever controls that server could read them; they aren't written to its disk.

::docs-table[Who may share files through a linked server]{kind="generic"}
| | |
| --- | --- |
| Super admins | Yes, in every vault. |
| New accounts with the `admin` role | Yes, in every vault. |
| `admin` accounts from before this permission existed | Only with a vault role that includes it: an upgrade gives it to nobody. |
| Everybody else | Only with a vault role that includes it. No built-in vault role does. |

To let somebody share files of one vault through a linked server, make a role for it on the server that has the files and give it to
them:

```bash
vh role vault create shares-outside --from power_user \
  --allow-files-share-through_server --allow-dirs-share-through_server
vh vault role assign films shares-outside --user maria --owner <owner>
```

In the web console, the permission is called **Share through a linked server**. A role needs it for files and for folders. It
holds for the whole vault and can't be set for single folders. Links and gifts with the server's own address don't need it.

## What The Public Server Sees

::docs-table[What the public server sees and does]{kind="generic"}
| | |
| --- | --- |
| The files | Pass through its memory, decrypted. They are not written to its disk or its logs. Like all memory, the operating system may move it to swap: encrypt the swap space or switch it off if that matters to you. |
| The link | Passes through too. Whoever controls that server could open the links and gifts it hands out, look through a folder you share, and put files into one you share for uploads. |
| Email codes | The server with the files makes, sends and checks them, with its own [operator email](/admin/operator-emails). |
| Other files, your console, your accounts | Nothing. |

:::callout[Use a server you control]{variant="warning"}
Naming the people who can open a link protects against one that was passed on. It doesn't protect against whoever runs the public server.
:::

## See And Stop What Goes Through

On the public server, super admins see **Shared through this server** on **Shares**, **Gifts** and **Linked servers**: each link and gift that
opens there for a linked server, with its address, when it was last used, what is running now, and how much went through. These
links belong to the other server, so none of them is in a vault or on a list of your own.

The public server keeps only what this takes: which server and which link, its kind, address and end date. What a link is called, it asks the
other server while you look, and doesn't keep. Tokens, file names and folders are never written down.

**Stop** ends one link here. Downloads that are running end within seconds, and whoever opens the link is told the same as for any link that
doesn't work. It stays that way, over restarts too, until an admin of this server chooses **Allow**; nobody on the other server can undo it.
There, the link is marked as stopped, and whoever sent it can move it to another server's address. **Stop all** ends everything of a linked
server: it is the switch of the next section.

```bash
vh peer proxy-mirror <home> --links             # what goes through here, with the ids
vh peer proxy-mirror <home> --stop <link>
vh peer proxy-mirror <home> --allow-link <link>
```

## A Quota On The Public Server

A rented server often comes with a traffic allowance. So that linked servers can't use it up in a day, its admin can set a quota under
**Settings › Sharing › Quota for links of linked servers**, or in `config.yaml`:

```yaml
sharing:
  enable_max_share_bandwidth: true
  max_share_bandwidth_volume: 3T     # a size such as 50G
  max_share_bandwidth_period: 1d     # 1d, 1w, or 1m for a month (30 days)
```

It is off by default. The period is the time before now, counted in whole hours, not the calendar's day.

- **What counts:** everything visitors download and upload, through links and gifts of linked servers and of the public server itself.
  A file passes that server twice, so enter half of an allowance that counts both directions.
- **What is refused:** only what belongs to linked servers. The public server's own links always go on.
- **Refused before it starts:** the size is compared with what is left before the first byte, and then put aside. So whatever starts also
  ends. One that breaks off keeps its place for half an hour, and asks only for what is missing.

Whoever opens such a link reads what the download needs, what is left, from about when there is room again, and a text to copy for the
administrator of that server, with a reference. A program gets the same as text, with status 503. The reference is in the
[audit log](/admin/audit-trail) of that server and in its log.

The admins of the public server are told when four fifths of the quota are used, when all of it is, and when something was refused. Whoever made
the link is told too, and the link is marked. When you give a link or a gift to a server that hasn't enough left for it, **Share through**
says so beforehand.

:::callout[Bigger than the whole quota]{variant="warning"}
Something bigger than the quota can never be downloaded there, however long you wait. Raise the quota above your largest gift, or choose a
longer period.
:::

What was put aside for downloads that are under way is forgotten when the public server restarts. What went through is not.

## Limit The Speed

On the server with the files, **Linked servers › Proxy Mirror › Speed limit** says how fast it sends through the public server, for
all downloads together. Use it to keep some of your upload line for yourself. A change counts at once, also for what is running. Pages, lists
and previews don't wait for it.

```bash
vh peer proxy-mirror <public> --speed 5MB       # a second; off: no limit
```

## Switch It Off

Switch it off under **Linked servers › Proxy Mirror**, on either server, or:

```bash
vh peer proxy-mirror <public> --allow off     # on the server with the files
vh peer proxy-mirror <home> --serve off       # on the public server
```

Either one is enough. Downloads that are running stop, and the links don't open until it is on again. Unlinking the servers does the
same. **Shares** and **Gifts** mark the links that don't open, and say why.

When somebody loses the permission, only their links stop working at the public server. They can move them to this server's own address, or
ask an admin for the permission; with it, the old link works again.

Taking an address off the public server's list doesn't end the links that have it. They are marked, because they may stop working once
that address leads somewhere else.

## Limits

The public server passes on up to 16 downloads at once for each linked server, 6 of them for one visitor. More get an answer to try
again. The speed is that of the slowest part: usually the upload at home, or the [limit you set](#limit-the-speed). Both servers need Vaulthalla 1.44 or later.

Related: [Sharing](/sharing), [Gifts](/sharing/gifts), [Linking Servers](/mirroring/linking-servers), [vh share](/cli/share),
[vh peer](/cli/peer).
