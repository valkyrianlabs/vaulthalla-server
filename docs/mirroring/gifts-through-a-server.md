---
title: Links And Gifts Through A Linked Server
navTitle: Links Through A Server
description: Let a linked server with a public address hand out the download links and gifts of a server at home that nobody can reach from outside.
order: 286
status: published
tags:
  - mirroring
  - linked-servers
  - sharing
---

# Links And Gifts Through A Linked Server

A server at home has the files, but nobody can reach it from outside. A small server on the internet has a public address, but
no room for the files. Link the two, and the public one can hand out the [gifts](/sharing/gifts) of the one at home, and its
[share links](/sharing) that are **Just the download**. Links to browse a folder or to upload into it always open at the server that
has the files.

The download passes through the public server while the recipient saves it. Nothing is stored there, and you open no port at home:
your home server makes every connection.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Switch It On

You need a super admin on each server and a [full-trust link](/mirroring/linking-servers) that the server at home dials.

:::steps

### On the public server

Say at which address its visitors reach it:

```bash
vh peer packages <home> --serve https://files.example.com
```

The address must use `https` with a certificate that browsers trust.

### On the server at home

Allow the public server to hand out links and gifts:

```bash
vh peer packages <public> --send on
```

`vh peer packages <public>` then shows the address. If it says that the other side isn't switched on yet, check the first step.

:::

In the web console, both are under **Linked servers › Gifts** in the row of the other server.

Share links need Vaulthalla 1.44 or later on both servers; gifts work with an older public server.

## Who May Send Through It

Sending files this way takes a permission of its own, on top of the one to share by link. The files pass through the other server's
memory decrypted, and whoever controls that server could read them; they aren't written to its disk.

::docs-table[Who may send files through a linked server]{kind="generic"}
| | |
| --- | --- |
| Super admins | Yes, in every vault. |
| New accounts with the `admin` role | Yes, in every vault. |
| `admin` accounts from before this permission existed | Only with a vault role that includes it: an upgrade gives it to nobody. |
| Everybody else | Only with a vault role that includes it. No built-in vault role does. |

To let somebody send files of one vault through a linked server, make a role for it on the server at home and give it to them:

```bash
vh role vault create gift-sender --from power_user \
  --allow-files-share-through_server --allow-dirs-share-through_server
vh vault role assign films gift-sender --user maria --owner <owner>
```

In the web console, the permission is called **Send files through a linked server**. A role needs it for files and for folders. It
holds for the whole vault and can't be set for single folders.

Links and gifts with your home server's own address don't need it.

## Send Something Through It

When you make a share link or wrap up a gift on the server at home, choose the public server under **Link opens at**. It is already
chosen when your server has no [public address](/sharing#where-links-open) of its own. The link then has the public server's address.
You can change this later: copy a gift's new link and send it again; for a share link, choose **Replace link…**. What you don't
choose it for can't be opened there. If there is nothing to choose, no linked server hands out your links, or you may not send files
of this vault that way.

How far a download is, and whether it was complete, is shown on your home server: it sends the files.

A link for people you name works too. They confirm their address on the public server's page, and the download starts.

Your home server has to be on and connected while somebody downloads. If it isn't, the page says that the files can't be reached
at the moment and that the link still works. A download that breaks off can be continued.

## What The Public Server Sees

::docs-table[What the public server sees and does]{kind="generic"}
| | |
| --- | --- |
| The files | Pass through its memory, decrypted. They are not written to its disk or its logs. Like all memory, the operating system may move it to swap: encrypt the swap space or switch it off if that matters to you. |
| The link | Passes through too. Whoever controls that server could open the links and gifts it hands out. |
| Email codes | Your home server makes, sends and checks them, with its own [operator email](/admin/operator-emails). |
| Other files, your console, your accounts | Nothing. |

:::callout[Use a server you control]{variant="warning"}
Naming the people who can open a link protects against one that was passed on. It doesn't protect against whoever runs the public server.
:::

## Switch It Off

```bash
vh peer packages <home> --serve off      # on the public server
vh peer packages <public> --send off     # on the server at home
```

Either one is enough. Downloads that are running stop, and the links don't open until it is on again. Unlinking the servers does the
same. **Gifts** and **Shares** on the home server mark the ones that can't be opened.

When somebody loses the permission, only their links and gifts stop working at the public server. **Gifts** and **Shares** tell them
why. They can choose **This server** under **Change › Link opens at** and send the new link, or ask an admin for the permission; with it, the old link
works again.

## Limits

The public server passes on up to 16 downloads at once for each linked server, 6 of them for one visitor. More get an answer to try
again. The speed is that of the slowest part: usually the upload at home.

Related: [Sharing](/sharing), [Gifts](/sharing/gifts), [Linking Servers](/mirroring/linking-servers), [vh peer](/cli/peer).
