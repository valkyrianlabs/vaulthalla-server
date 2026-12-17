---
title: Paired Devices
navTitle: Devices
description: Pair Vaulthalla Desktop with your account, approve it by number matching, manage and revoke devices, and control whether devices on other hosts may connect.
order: 40
status: published
tags:
  - admin
  - devices
  - security
  - cli
---

# Paired Devices

Vaulthalla Desktop (the native macOS app) talks to a node through the **device listener**, a separate endpoint
the daemon serves itself on port `36972`. A paired device acts as the account that approved it, with that account's
permissions, narrowed by the device's scope (read, write, destructive or full; `vh device scope`). For an AI app on
the device, a `read` scope allows the file tools `fs_list` and `fs_read`, a `write` scope all of them but `fs_delete`
(`vh device scopes` lists every tool a scope allows). Pairing never asks for a password and never uses
a browser cookie; each side pins the other's key instead.

## Quick answer

::docs-table[Common device tasks]{kind="generic"}
| I want to | Do this |
| --- | --- |
| Pair a Mac | **Devices › Pair a device** in the web console, or `vh device pair` on the node, then pick the code the Mac shows ([Pair a device](#pair-a-device)). |
| Pair a Mac that runs on the server's own host | Nothing: Desktop sets it up by itself ([This Mac pairs on its own](#this-mac-pairs-on-its-own)). |
| Pair a device into another user's account | Super admin only ([Pair a device into another account](#pair-a-device-into-another-account)). |
| Unpair a lost or retired Mac | `vh device revoke <id>` or the revoke button in **Devices** ([Manage devices](#manage-devices)). |
| Turn off or check a key backup | **Devices › My devices**, Key backup column ([Approvals And Key-Backup Grants](#approvals-and-key-backup-grants)). |
| Let a Mac connect from another network | `vh device remote enable`, then see [Direct Device Connections](/admin/direct-connections). |

:::toc[On this page]{depth="3" theme="compact"}
:::

## How the device listener works

- It uses TLS 1.3 with a certificate on both sides. Both certificates are self-signed and both sides pin each
  other's key, so no certificate authority, nginx or Let's Encrypt is involved, and a renewed certificate for the
  same key changes nothing.
- The listener, relayed streams and links between servers offer exactly two key exchange groups: `X25519MLKEM768`
  first, then `X25519`, where the server's OpenSSL offers the hybrid group (OpenSSL 3.5 and later), and `X25519` alone
  on OpenSSL 3.0. Desktop, the portal's relayed connections and other Vaulthalla servers all offer `X25519`; a client
  that offers neither group can't connect. `vh device list --json` shows each device's negotiated
  group since the daemon started (`tls_group`), and `vh peer list` each link's.
- The daemon creates its key on first start and seals it like its other secrets (the TPM on Linux). The certificate
  lives next to them in the state directory (see [Runtime Paths](/reference/runtime-paths)).
- **It listens on loopback only by default** (`127.0.0.1`, and `::1` where the host has IPv6), so only a Desktop on
  the same machine can connect. Turn on remote connections (below) to let Macs on your network pair; the listener
  then accepts IPv4 and IPv6 on every interface (IPv4 only where IPv6 is disabled).
- A connection is authorized once, when it connects, by the key it presents. A key that isn't a paired device can
  only ask to pair; everything else is refused.

## Pair a device

Any signed-in user can pair devices to their own account, from the web console or the CLI. Pairing into someone
else's account is a super admin's decision ([below](#pair-a-device-into-another-account)).

### In the web console

1. Open **Devices** (in the navigation, or **Your devices** in the account menu) and click **Pair a device**. The
   dialog opens a pairing window for your account and counts down the time it stays open.
2. In Vaulthalla Desktop, add this server and choose **Pair**. The Mac shows a six-digit code, for example
   `482 913`.
3. The dialog lists the Mac's request (its name, platform, app version and address) with three codes. Click the
   one the Mac shows. The dialog says **Paired** and the Mac appears in your list; Desktop finishes connecting on
   its own.

A wrong click declines the request ("That code didn't match, so the request was declined"); start pairing again on
the Mac and it shows a new code. **Deny** declines a request you didn't start. Closing the dialog closes your
pairing window. If another user is pairing on the node at that moment, the dialog says so; try again when they're
done.

The dialog shows the address and port to enter in Desktop, how long the pairing window stays open (by the node's
clock), and a warning when remote connections are off. On servers that advertise their addresses it also lists them
(with a copy button) and offers **Open in Vaulthalla Desktop**, a `vaulthalla://pair` link that fills in Desktop's Add
Node sheet with those addresses and the server key. The link only saves typing: the code match is still the proof
(see [Pairing Links](/admin/direct-connections#pairing-links)).

### With the CLI

1. On the node, open a pairing window (it lasts 10 minutes):

   ```bash
   vh device pair
   ```

2. In Vaulthalla Desktop, add the node (its address and port `36972`). The Mac shows a six-digit code, for
   example `482 913`.
3. `vh device pair` lists the request with the Mac's name, platform and address, and offers three codes. Pick the
   one the Mac shows. A wrong pick **denies** the request; the Mac then starts over with a new code.

```text
Pairing request 7f3a9c1d2e4b6a80 from "Studio Mac" (macOS 1.0.0) at 192.168.1.42
Which code does the device show?  [1] 019 337   [2] 482 913   [3] 760 001
```

Without a terminal (scripts, `--non-interactive`), `vh device pair` only opens the window. Then:

```bash
vh device pending                                  # the requests and their three codes
vh device approve 7f3a9c1d2e4b6a80 --code 482913   # the code the Mac shows
vh device deny 7f3a9c1d2e4b6a80
vh device pair --close                             # close your window early
```

Only one pairing window is open on a node at a time; while another user's window is open, `vh device pair` says
until when. A super admin can close it early with `vh device pair --close --any`.

:::callout[Compare the codes, every time]{variant="warning"}
The code is what proves the Mac is talking to this node and not to something in between. Never approve a request
you didn't start, and never pick a code the Mac isn't showing.
:::

### Pair a device into another account

A super admin can pair a new device into **another account**: from the web console or from a paired Mac running
Vaulthalla Desktop (through the WebSocket API, `device.pairing.open` and `device.pairing.approve` take a `user_id`).
No other role can, and an agent, a scoped device or a device connected through the relay never can.

- The device belongs to that account and has **its** permissions, never the super admin's.
- The usual `device.trust` approval applies, as for a device paired into your own account.
- The audit trail names both the super admin (the actor) and the account.
- Only whoever opened the window sees and answers its requests. A window opened for another account is still the
  node's one pairing window.

The protocol, including `may_pair_for_others`, which tells Desktop beforehand whether to offer it, is in
[Device Approvals](/reference/device-approvals#into-another-account).

### This Mac pairs on its own

When Vaulthalla Desktop runs on the same Mac as the server, it sets that server up by itself: at launch, or as soon
as a server is installed while it runs. The `valkyrianlabs/tap/vaulthalla` cask installs both and opens Desktop once,
so the install ends with this Mac's server already in Desktop. There is no code to compare and nothing to click.

The trust comes from your macOS account. Desktop runs `vh` as you, over the daemon's local socket, where the daemon
recognizes your account from the kernel and acts as the Vaulthalla user bound to it (the person who installed the
server is bound to `admin`; see [CLI access](/macos/installation#what-the-installer-does)). Nothing on the network is
trusted more than before: it is the pairing you could run in Terminal, done for you.

1. `vh device pair --json` opens your pairing window and returns the device listener's port, the node id and the
   server key.
2. Desktop saves the node at `127.0.0.1` and that port, and connects pinned to that key, so another server is refused
   before anything is sent.
3. Desktop confirms with `vh device pending --json` that the request carries this Mac's key and code, approves it
   with `vh device approve <request> --code <code>`, and closes the window.

The device then appears in your list like any other and is managed and revoked the same way. Desktop doesn't do this
if your account isn't enrolled for `vh` (it isn't in the `_vaulthalla` group, or no Vaulthalla user is bound to it),
after you removed this Mac's server from Desktop, or with **Keep me signed in on this Mac** off.

## What a paired device can reach

Over its connection to the device listener, a paired device can use the web console's operations (as its account),
download, preview and upload files (the same permission checks as the web console; share links are not offered there)
and, for AI agents on the Mac, remote MCP at `/mcp`: the same tools, limits and confirmations as `vh mcp` (see
[AI Agents And MCP](/admin/mcp-and-agents)). An agent can never approve pairing requests, turn remote connections on
or off, or export keys or secrets.

## Manage devices

**Devices** in the web console lists your devices: name, platform, app version, when it was paired and last seen,
its last address and its device id (the short form; the copy button copies all of it). Use the pencil to rename a
device and the revoke button to unpair it. Revoked devices stay in the list behind **Show revoked**. Super admins
also get **Devices › All devices**, which lists every user's devices with their owner.

From the CLI:

```bash
vh device list                      # your devices, revoked ones included
vh device list --all                # every user's devices (super admins)
vh device rename 3 "Studio Mac"
vh device revoke 3                  # or the first 8+ characters of its device id
```

Revoking is final: the device's open connections close at once and its key is never accepted again. To use that Mac
again, pair it again (Desktop creates a new key). A user can revoke their own devices, a super admin can revoke
anyone's, and Desktop can unpair itself.

A device follows its account:

- Permission and role changes apply to its open connections on the next request.
- Deactivating the account refuses the device's requests; reactivating it restores them.
- A password reset, role change or deactivation closes the device's open connections, which then reconnect.
- Deleting the account deletes its devices.
- Resetting the account's MFA or signing in with a recovery code revokes the devices' key-backup grants; the devices stay paired.

## Approvals And Key-Backup Grants

A paired Mac proves which device is connecting, never that a person is there. Sync, file access and transfers never
ask for anything. A few actions need a person's approval, and the Mac asks for it in one of two ways:

::docs-table[How a device gets an approval]{kind="generic"}
| Way | What approves | Covers |
| --- | --- | --- |
| Touch ID on the Mac | The Mac's **approval key**, signed after Touch ID. One action and one target each; expires after two minutes. | Vault-key operations and approving another device only. |
| A passkey in the web console | Anything else Desktop asks for appears for every console tab you are signed in to, and only a passkey approves it. An authenticator code or a password can't. | Every other approval. Without a passkey, do the action in the console or with `vh`. |

A new Mac can be approved from a Mac you already paired, with Touch ID, instead of from the console. Pairing from the
console or with `vh device pair` works as before, and the local CLI never asks for an approval.

### What an approval key is

A **device approval key** is a second key a paired Mac keeps, separate from the key that connects it to the node (that
one has to work unattended). Vaulthalla Desktop creates it in the Mac's Secure Enclave, where it can't be exported and
every signature needs Touch ID or the Mac password. The node stores only its public half, one per device.

- It is registered with the pairing request, or later (once) for a device that was paired without one. A paired
  Mac with full access, connected directly, registers its first key itself, with no console approval: it is already
  trusted by its device key. A Mac with limited access, or one that reaches the node through a relay rather than directly, can't.
- It approves only vault-key operations and approving another device. Anything else needs a passkey in the console.
- The node can't check that the key really asks for Touch ID; it trusts the key because it came with an approved
  pairing or from the paired Mac itself, it can't be exported, and each signature covers one action and one target.
- Revoking the device revokes its approval key.

### Replace the approval key

A Mac can move to a new approval key, for example when Vaulthalla Desktop creates one that also allows the Apple
Watch. The current key signs a request that names exactly the new key, after the person confirms on the Mac. Nothing
in the console is needed, and a console approval or step-up can't do it instead.

- The old key is retired for good: it never approves anything again and can never be registered again, on this device
  or another.
- Only a full-access device connected directly can replace its key: never a scoped device, or one paired or connected
  through the relay.
- A Mac with no approval key can't replace one; it registers one instead.
- The replacement is recorded in the audit trail as `device.approval.key.replace`.

The challenge, payload and error answers are in [Device Approvals](/reference/device-approvals#replacing-the-approval-key).

### Key backup

Automatic 1Password key backup is a *key-backup grant*: it lets one paired Mac back up the keys of the
vaults it names, with no prompt, on every reconnect and after every key rotation. Any other key export from that Mac
(another vault, a manual export) needs your approval each time. **Devices › My devices** has a Key backup column to
confirm or turn off a grant.

- Every Mac that was paired before grants existed kept backing up: it got a *migrated* grant over exactly the vaults
  its account could export at upgrade time. Confirm it or turn it off. A Mac paired later asks once, when you turn
  backup on, and a new vault is added deliberately, never automatically. Each of these is one Touch ID (or Apple
  Watch, or Mac password) prompt on the Mac, however many vaults it adds, with no trip to the web console.
- More than 60 vault key exports in an hour pauses the grant and notifies you; confirm it to resume.
- A grant ends when the Mac is unpaired, the account is deactivated, deleted or loses the export permission, its MFA is
  reset, someone signs in with a recovery code, or the Mac hasn't connected for 90 days. After a recovery-code
  sign-in the same Mac can turn backup back on with Touch ID during the cooldown, for the same vaults only.
- Grant changes and backups are in the audit trail: `vh audit list --action keys.backup.` (approvals:
  `--action device.approval.` and `--action auth.approval.`).

The Desktop side (the prompts, turning backup on per vault) ships in Vaulthalla Desktop. See
[Multi-Factor Sign-In](/admin/mfa#desktop-approvals-and-key-backup-grants) and the protocol in
[Device Approvals](/reference/device-approvals).

## Remote connections

Remote connections are a node setting, changed by super admins. In the web console, **Devices › All devices ›
Remote connections** shows whether the listener is listening, its address and port, its open connections, any bind
error and the server key fingerprint (the pin Desktop records), with an **Allow remote connections** switch. Off,
only this machine can pair and connect; on, Macs on your network can pair and reconnect. **Settings › Device
listener** links there. From the CLI:

```bash
vh device remote status    # where the listener listens, and the node's key fingerprint (the pin)
vh device remote enable    # every interface: Macs on the network can pair and connect
vh device remote disable   # back to loopback; connections from other hosts close
```

The listener moves at once, without restarting the daemon. The choice is saved in `config.yaml`
(`device_server.remote`) and kept across restarts and upgrades. Before enabling it, decide who should reach port
`36972/tcp` and set the firewall to match: networks you trust only, or the internet through a router port forward.
Every connection needs a client certificate, and only paired keys get past pairing. Connecting from outside your
network (direct WAN, a TLS passthrough on 443, firewall commands, DNS and Cloudflare) is covered in
[Direct Device Connections](/admin/direct-connections).

### Where devices are told to connect

A paired Mac asks the node where else it can be reached and picks the best route on its own: this machine, the
local network, a VPN such as Tailscale or WireGuard, the internet, then a TLS passthrough. The node lists its
interface addresses (classified by range; container and bridge interfaces are left out), `<hostname>.local` where an
mDNS responder runs (always on macOS, avahi on Linux), and the names you add under `device_server.advertise` in
`config.yaml`. It never asks an outside service for its public address, so list port forwards, tunnels and TLS
passthroughs there yourself:

```yaml
device_server:
  advertise:
    hostnames: ["nas.home.arpa"]
    public:
      - {host: device.example.com, port: 36972}
      - {host: device.example.com, port: 443, kind: passthrough}
```

`passthrough` marks an SNI router on 443 in front of the listener
([nginx example](/https/nginx#share-port-443-with-vaulthalla-desktop)). Any name a device reaches from outside must be
a DNS-only record, never a Cloudflare-proxied one. Restart the daemon after editing `config.yaml`.

`vh device remote status` and the web console's **Remote connections** card show where the listener is bound. Super
admins also see, through the ws `device.remote.status` diagnostics, the addresses devices are told, what the host
firewall looks like (read from its configuration only; "unknown" when it can't be told without root) and when a
device last connected from a public address. These checks look at the node only and can't prove that it is
reachable through a router: a Desktop connecting from outside is the proof (see
[Check That It Works](/admin/direct-connections#check-that-it-works)).

## Troubleshooting

::docs-table[Device problems]{kind="problems"}
| Symptom | Cause | Fix |
| --- | --- | --- |
| `vh device remote status` says it is not listening | Usually the port is in use by another program. The reason follows in the output. | Free the port. The daemon keeps retrying every 30 seconds; nothing else is affected. |
| Desktop says the node's identity changed | The node's key was replaced: the state directory was restored without its sealed secrets, or a super admin ran `vh secret device-identity rotate`, which also revokes every paired device ([Rotate The Device Identity](/vaults/secrets-and-key-export#rotate-the-device-identity)). | Pair again; the old pin can't be trusted automatically. |
| Desktop says this Mac was unpaired | The device was revoked, or its account deleted. | Pair again. |
| Desktop connects on the LAN but not from outside, or a route shows an error | Routing, firewall or DNS. | See the symptom table in [Direct Device Connections](/admin/direct-connections#troubleshooting). |

:::related
- [Device Approvals](/reference/device-approvals) The approval key, signed challenges and console approvals, protocol level.
- [Direct Device Connections](/admin/direct-connections) Reaching the node from outside your network.
- [Multi-Factor Sign-In](/admin/mfa#desktop-approvals-and-key-backup-grants) Step-up families and the recovery cooldown.
- [vh device](/cli/device) Every `vh device` command and option.
:::
