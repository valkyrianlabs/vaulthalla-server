---
title: Linking Servers
navTitle: Linking Servers
description: Pair two Vaulthalla servers, give the linked server a vault role, check the link's health, rotate keys and unlink.
order: 281
status: published
tags:
  - mirroring
  - linked-servers
---

# Linking Servers

Each linked server pins the other server's key during pairing. Either server can reconnect after a restart
or network loss. **API only – low trust** lets the servers exchange signed price catalogs. **Full trust**
also lets you set up [mirrored vaults](/mirroring). Each vault still needs a separate grant.

Linking takes a super admin on each server. Run `vh` as your own account, not with `sudo`.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Reduce Duplicate Price Scraping

Suppose your server and a second price scraper both link to the same server. The second operator can
let that mutual server introduce their scraper by opening its row in **Linked servers** and choosing **Price introductions**.
The operator enters the device address and port they want other operators to see. Introductions are off
by default. To enable them through peer 3 from the command line, run the following on the second scraper.

```bash
vh peer introduce 3 prices.example.org:36972
```

This permission stays on until the operator unlinks or turns it off with `vh peer introduce 3 off`.
Existing suggestions expire within 90 seconds after the last announcement. Anyone who saw an address
can remember it. Only share an address you are comfortable disclosing to those operators.

When both scrapers are active and discovery allows two hops, **Linked servers** and `vh peer list`
can suggest a direct link. The suggestion shows the mutual server and the proposed address. A relay can
give a false address. Confirm it with the other operator before connecting.

1. Ask the other operator to choose **Accept a link** or run `vh peer pair`.
2. Choose **Review low-trust link**. Check the address and leave **API only – low trust** selected.
   The equivalent command is `vh peer link prices.example.org:36972 --trust api`.
3. Compare the trust level and code directly with the other operator. They approve by picking the matching code.

The introduction supplies no identity key. Pairing establishes the pins. A server must independently trust
the price publisher and verify current coverage for all its providers before its local bot can stand down.
If the supplying link fails, the local bot can resume. An API-only link cannot grant access to identities,
vaults or opaque copies.

### Verify the Price Publisher Separately

On the server that will keep scraping, a super admin can run `vh peer publisher-key` to print its
public verification key. Compare the complete PEM directly with that operator. To trust that publisher,
save the verified PEM on the consuming server and set `pricing.storage_rates_api.signature_public_key_path`
to the file's path. Restart that server to load the key. Check `vh pricing status`.

This setting also selects the verification key for your configured HTTP price source and its mirrors.
Review [Pricing Source](/reference/configuration#pricing-source) before changing it. Use only source URLs
that serve catalogs signed by the chosen publisher. If you need a different verification key for your
current HTTP source, keep your current configuration and leave both scrapers running.

## Upgrade an API-only Link

Ask the other operator to open a new pairing window. Choose **Upgrade** on the existing link or run
`vh peer link 3 --trust upgrade` for peer 3. The server uses the saved endpoints and pinned key.
Confirm **Upgrade to full trust** and compare the fresh code. The original link keeps its name and number.
If the connection fails after one side records approval, check both servers with `vh peer list`.
If their trust levels differ, unlink on both sides and pair again. Either side can unlink at any time.

## Link Two Servers

In these steps, **server A** accepts the link and **server B** dials it. Either can play either part; usually A is the
server that has the vault you want to mirror.

:::steps

### Let the other server reach this one

Linking uses the device listener (port `36972` by default). On a server that should be reachable from other hosts,
open it beyond this host, and allow the port through any firewall between the two:

```bash
vh device remote enable
vh device remote status
```

### Open a window on server A

```bash
vh peer pair
```

You will see when the window closes (10 minutes from now), this server's name, node id and key, and the addresses the
other server can use:

```text
Window for linking a server open until 2026-12-01 14:32:00 UTC.
This server: "core", node 7f3c…
  key 3a9e…
  reachable at 192.0.2.10:36972 (lan)
On the other server run `vh peer link <address>`, then pick the code it shows here.
Waiting for the other server... (Ctrl-C to stop)
```

Only one pairing window can be open at a time, and it is shared with [device pairing](/admin/devices).

### Dial it from server B

```bash
vh peer link core.example.net        # host, host:port or [v6]:port; port 36972 by default
```

Server B prints the server it reached, its key, and a six-digit code to pick on server A, then waits.

### Pick the code on server A

`vh peer pair` on server A shows the request and three codes:

```text
Which code does the other server show?  [1] 482 913   [2] 107 554   [3] 930 216
```

Pick the one server B printed. A wrong pick declines the request; start again with `vh peer link` on server B. Both
servers print `Linked:` with the other's name, node id and number, and each lists the other with `vh peer list`.

:::

To approve later instead of waiting at the prompt, leave `vh peer pair --json` open the window without waiting, then:

```bash
vh peer pending                                  # requests, each with three codes
vh peer approve <request> --code <code>
vh peer deny <request>
```

### Pin the other server's key

To trust nothing but the server you expect, give its key (SPKI SHA-256, 64 hex digits, as `vh peer pair` prints it)
with `--fingerprint` on either side. Any other key is refused:

```bash
vh peer link core.example.net --fingerprint <hex>
vh peer approve <request> --code <code> --fingerprint <hex>
```

Without a fingerprint, the code you compare is the check.

### In the web console

**System › Linked servers** (super admins only): **Accept a link** on server A opens the window and shows this server's
key and addresses; **Link a server** on server B dials it by address and port, optionally pinned to its key, and shows
the code to click on server A's request. Making a link asks you to confirm it's you.

## Give The Linked Server A Vault Role

A linked server is never a user. On the core, what its people may do in a vault it mirrors is a vault role: the default
for the link, or one for a single vault. It is sent to the mirror with the vault and every time it changes, and it is
the limit on what the mirror's people may change there.

::docs-table[Linked server roles]{kind="generic"}
| Command (on the core) | Effect |
| --- | --- |
| `vh peer policy set <server> reader` | Its people may only read the vaults it mirrors from here. |
| `vh peer policy set <server> contributor` | They may also change files. Any vault role's name or id works. |
| `vh peer policy set <server> none` | No default role: nobody there can open a mirrored vault unless the vault assigns one. |
| `vh peer policy show <server>` | The current default, who set it and when. |
| `vh vault role assign <vault> <role> --peer <server>` | A role for one vault, overriding the default. `implicit_deny` means no access to that vault whatever the default says. |
| `vh vault role remove <vault> ... --peer <server>` | Go back to the link's default for that vault. |

Whoever may assign vault roles on a vault may set its role for a linked server; the link's default needs that on every
vault. `vh vault role list <vault>` shows a linked server's role by name. See [vault roles](/admin/users-groups-roles).

## Approve A Mirror Account

To give a particular mirror account access, get its user ID and `created_at` timestamp from the mirror. Use the
vault ID on the core and run the command there. The role is bounded by the linked server's existing vault role.

```bash
vh peer policy account-set <mirror> <core-vault-id> <mirror-user-id> <created-at> contributor
```

The mirror keeps the core-managed role for this account and refreshes it when connected. An open file can still be
sealed into the queue if the link drops. The core checks the current permissions when it receives the queued
change and keeps the original submitter in the change history. If the core refuses the change, the mirror retains
it among the vault's held changes. Use `none` in place of the role to revoke the account's access.

## Check A Link

```bash
vh peer list            # every linked server and its link's health; --all adds unlinked ones
vh peer info <server>   # its key, announced next key, version, endpoints, who compared the code
```

A healthy link reads `connected since <time> (this server dialled, 12 ms)`, or `it dialled` when the other server made the connection. The web console's
**Servers** tab shows the same: connected since when, which side dialled, the round trip and the other server's version.

## Rename Or Unlink

```bash
vh peer rename <server> <name>     # this server's own label; the other keeps its own name for this one
vh peer unlink <server>
```

Unlinking closes the link and refuses the other server's key from then on. The other server is told (if it is
connected) and unlinks too. Every mirror between the two ends, and each server keeps the copies it holds as
[orphaned copies](/mirroring/states-and-recovery#orphaned-copies). No files, vaults or accounts change on either server.
Linking them again takes a new pairing with a new code; to mirror a vault both still hold, see
[Reconnecting A Mirror](/mirroring/relink).

## Rotating This Server's Identity

`vh secret device-identity rotate` tells every connected linked server about the new key first, signed by the old one,
and they keep their links. Servers that were not connected at that moment are unlinked and must be linked again.
`--revoke-peers` is the emergency rotation: it tells no one and drops every link. See [vh secrets](/cli/secrets).

## If Linking Fails

::docs-table[Linking problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| `vh peer link` cannot connect | Server A's device listener only listens on that host, or a firewall blocks port `36972` | On server A, `vh device remote enable` and `vh device remote status`; open the port between the two hosts. |
| "Another pairing window is open" | A device or a server is being paired on that server; one window at a time | Wait for it to finish, or close yours with `vh peer pair --close`, then try again. |
| `peer pair: the window closed` | The 10 minutes ran out; its requests expired | Run `vh peer pair` again, then `vh peer link` again on the other server. |
| "That code didn't match, so the request was declined" | A wrong code was picked | Start again with `vh peer link` on the other server. |
| `peer approve: no pending link request` | The request expired or was already answered | Start the link again on the other server. |
| Refused, naming who may run it | You are not a super admin, or ran `vh` with `sudo` (root is not a super admin here) | Run `vh` without `sudo`, as a super admin account. |
| The link shows not connected after a restart | The other server is down or unreachable at its endpoints | `vh peer info <server>` shows its endpoints; the link comes back by itself once it is reachable. |

Related reference: [vh peer](/cli/peer), [vh device](/cli/device), [Direct Device Connections](/admin/direct-connections).
