---
title: Gifts Through A Linked Server
navTitle: Gifts Through A Server
description: Let a linked server with a public address hand out the gifts of a server at home that nobody can reach from outside.
order: 286
status: published
tags:
  - mirroring
  - linked-servers
  - sharing
---

# Gifts Through A Linked Server

A server at home has the files, but nobody can reach it from outside. A small server on the internet has a public address, but
no room for the files. Link the two, and the public one can hand out the [gifts](/sharing/gifts) of the one at home.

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

Allow the public server to hand out gifts:

```bash
vh peer packages <public> --send on
```

`vh peer packages <public>` then shows the address. If it says that the other side isn't switched on yet, check the first step.

:::

In the web console, both are under **Linked servers › Gifts** in the row of the other server.

## Send A Gift Through It

When you wrap up a gift on the server at home, choose the public server under **Link opens at**. The link then has its address.
You can change this later; copy the new link and send it again. Gifts you don't choose it for can't be opened there.

Your home server has to be on and connected while somebody downloads. If it isn't, the page says that the files can't be reached
at the moment and that the link still works. A download that breaks off can be continued.

## What The Public Server Sees

::docs-table[What the public server sees and does]{kind="generic"}
| | |
| --- | --- |
| The files | Pass through its memory, decrypted. They are not written to its disk or its logs. |
| The link | Passes through too. Whoever controls that server could open the gifts it hands out. |
| Email codes | Your home server makes, sends and checks them, with its own [operator email](/admin/operator-emails). |
| Other files, your console, your accounts | Nothing. |

:::callout[Use a server you control]{variant="warning"}
**Confirm by email** protects against a link that was passed on. It doesn't protect against whoever runs the public server.
:::

## Switch It Off

```bash
vh peer packages <home> --serve off      # on the public server
vh peer packages <public> --send off     # on the server at home
```

Either one is enough. Downloads that are running stop, and the links don't open until it is on again. Unlinking the servers does the
same. **Gifts** on the home server marks the ones that can't be opened.

## Limits

The public server passes on up to 16 downloads at once for each linked server, 6 of them for one visitor. More get an answer to try
again. The speed is that of the slowest part: usually the upload at home.

Related: [Gifts](/sharing/gifts), [Linking Servers](/mirroring/linking-servers), [vh peer](/cli/peer).
