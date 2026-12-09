---
title: Opaque Vaults
description: Vaults this server hosts as ciphertext only, for a key owner elsewhere - what you can see of them, how to dump one, and what a dump holds.
order: 259
status: published
tags:
  - vaults
  - encryption
  - backup
---

# Opaque Vaults

An opaque vault is a vault this server hosts for someone else: its key owner, another Vaulthalla server or a
Vaulthalla Desktop, keeps the keys, and this server holds only ciphertext. It has no file names, no folders and no
keys for the vault, so it can't open, preview, search, share or decrypt anything in it. This server never creates an
opaque vault itself: its key owner places it here.

Quick answer: list them, look at one, and dump one for its key owner.

```bash
vh vault opaque list
vh vault opaque info <vault>
vh vault opaque dump <vault> ./vault.tar
```

All three are for super admins. Every other command refuses an opaque vault (exit status 77 on the command line,
`opaque_vault` in the web console and the API), and it appears in no other vault list. The reference is
[vh vault opaque](/cli/vault#vh-vault-opaque).

:::toc[On this page]{depth="2" theme="compact"}
:::

## What You Can See

The read-outs are everything this server knows about an opaque vault:

::docs-table[Opaque vault read-outs]{kind="generic"}
| Read-out | What it is |
| --- | --- |
| Display name | The vault's public name, as its key owner gave it. |
| Vault uid | The key owner's id for the vault. |
| Storage used | The bytes its objects and encrypted manifest generations take on this server. |
| Objects | How many encrypted objects it holds, and how many no manifest generation names yet. |
| Key owner | The key owner's node id and the fingerprint of its key. |
| Last generation | The newest encrypted manifest generation this server accepted, and when it arrived. |

In the web console, super admins see them under **Vaults**, in an **Opaque vaults** section below the vault list
(shown only when this server hosts one). The console has no other view of an opaque vault. Under **Health**, the
storage page counts opaque vaults and the bytes they take, since their ciphertext is on this server's disk even though
they have no storage backend of their own.

## Dumping An Opaque Vault

A dump is the whole vault as ciphertext, for its key owner's recovery or as an emergency copy. It streams to the
machine `vh` runs on and is never written on the server:

```bash
vh vault opaque dump 12 ./vault-12.tar
vh vault opaque dump 12 - | ssh backup-host 'cat > vault-12.tar'
```

The file is a tar archive. Extracted, it is one folder named after the vault's uid:

```text
opaque-vault-<uid>/
  objects/<object id>     every encrypted object, as held
  manifests/<generation>  every encrypted manifest generation
  vault.json              the index, written last
```

`vault.json` names the vault's uid, display name and key owner, the newest generation, and every object's and
generation's size and BLAKE2b-256 hash, so the copy can be checked without this server. With the key owner's keys the
dump restores the vault on its own; this server is not needed for that.

Held bytes that no longer match their recorded size or hash (damaged on this server's disk) are put in as they are and
marked `damaged` in `vault.json`; a file that is missing is left out and marked the same way. The command says so on
standard error.

While a dump runs, new writes from the key owner wait, so the dump is a consistent copy. Agents (`vh mcp`) can't
dump an opaque vault: what leaves the server is a person's decision. Each dump, finished or not, is recorded in the
audit trail.

## What An Opaque Vault Isn't

- It's not a backup of a vault you own: this server can't read it. Back up your own vaults as described in
  [Backup And Recovery](/vaults/backup-and-recovery).
- It's not reachable through the Linux mount, `vh fs`, the S3 gateway, shares or the web console's file browser.
- Its key owner decides what it keeps: this server deletes objects only when the key owner says so.
