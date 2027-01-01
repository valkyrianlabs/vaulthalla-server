---
title: Configuration
description: Reference for the Vaulthalla config.yaml keys operators commonly need, with their built-in defaults and what they do.
order: 710
status: published
tags:
  - reference
  - configuration
  - operations
---

# Configuration

`config.yaml` holds the settings that are intentionally file-based. Edit it, then restart the daemon:

:::tabs{default="linux" sync="os"}

:::tab[Linux]{value="linux"}
```bash
sudoedit /etc/vaulthalla/config.yaml
sudo systemctl restart vaulthalla
```
:::

:::tab[macOS]{value="macos"}
```bash
sudoedit "/Library/Application Support/Vaulthalla/config.yaml"
sudo launchctl kickstart -k system/sh.vaulthalla.server
```
:::

:::

Several sections below say where a bad value stops the daemon from starting.

::docs-table[config.yaml location]{kind="paths" layout="table"}
| Path | Platform |
| --- | --- |
| `/etc/vaulthalla/config.yaml` | Linux |
| `/Library/Application Support/Vaulthalla/config.yaml` | macOS |

The keys are the same on both platforms. Installs write the file only when it is missing and upgrades never overwrite it. The daemon reads it at startup, so changes need the restart above.

Most operators should use CLI setup commands for lifecycle changes and edit `config.yaml` only for settings that are intentionally file-based.

Settings changed in the web console or with `vh` are saved to the same file. Only the values you change are written: your comments, the order of the keys and everything else stay as they are. If you edited the file and haven't restarted yet, your edits stay too. Only a change to a setting you also edited by hand is refused, with a message that names it: restart the server first, then change it again.

The **Default** column of each table is what the daemon uses when the key is missing. The shipped `config.yaml` spells out most keys, with the same values.

:::toc[On this page]{depth="3" theme="compact"}
:::

## Sizes

Vaulthalla counts sizes in 1000 and writes them as kB, MB, GB and TB, in the web console, in `vh` and in Vaulthalla Desktop. That is
how disks are sold and how macOS and most Linux file managers count. `10GB` is 10,000,000,000 bytes.

A size in `config.yaml` or for `vh` is a number with its unit, such as `500MB` or `1.5TB`. For the units that count in 1024, write
`KiB`, `MiB`, `GiB` or `TiB`: `10GiB` is 10,737,418,240 bytes, which is shown as 10.7 GB. In a file a size always needs its unit; only
`0` stands alone.

### Files From Before

Earlier versions counted in 1024. A limit you already have keeps exactly its size in bytes: `max_size_mb: 10240` stays 10,737,418,240
bytes and is shown as 10.7 GB. No file is rewritten at an upgrade. The earlier names stay valid, and a number below one of them counts
as it always did:

::docs-table[Earlier names of sizes]{kind="generic"}
| Earlier name, counts in 1024 | Name now, takes a size with its unit |
| --- | --- |
| `http_preview_server.max_preview_size_mb` | `http_preview_server.max_preview_size` |
| `s3_gateway.max_body_size_mb` | `s3_gateway.max_body_size` |
| `s3_gateway.multipart.min_part_size_mb` | `s3_gateway.multipart.min_part_size` |
| `caching.max_size_mb` | `caching.max_size` |
| `preview.derive.max_ram_mb` | `preview.derive.max_ram` |
| `preview.derive.max_output_mb` | `preview.derive.max_output` |
| `auditing.audit_log.rotate_max_size` | `auditing.audit_log.rotate_size` |
| `auditing.audit_log.max_retained_logs_size` | `auditing.audit_log.max_total_size` |

When both names are in the file, the new one counts. When you change such a limit in the console, its line gets the new name.

## Service Endpoints

::docs-table[Service endpoints]{#service-endpoint-keys kind="fields" from="config:"}
| Key | Default | Meaning | fact |
| --- | --- | --- | --- |
| `websocket_server.enabled` | `true` | Serve the WebSocket API. | |
| `websocket_server.host` | `127.0.0.1` | Listen address. Loopback: browsers reach `/ws` through the proxy, which terminates TLS. | |
| `websocket_server.port` | `36969` | Listen port. | |
| `websocket_server.max_connections` | `1024` | Open WebSocket connections across all users and share recipients. | |
| `http_preview_server.enabled` | `true` | Serve previews, downloads, media playback and text saves. | |
| `http_preview_server.host` | `127.0.0.1` | Listen address, behind the proxy's `/preview`, `/download` and `/upload` routes. | |
| `http_preview_server.port` | `36970` | Listen port. | |
| `http_preview_server.max_connections` | `512` | Concurrent connections; each runs on its own thread, so a long video stream never blocks other requests. | |
| `http_preview_server.max_preview_size` | `512MiB` | Largest source file rendered into an image or PDF preview. See [Rich Previews](#rich-previews). | |

`websocket_server` is the API the web console (and public share pages) talk to through Nginx's `/ws` route. Past `max_connections`, new connections get `503` with `Retry-After` until one closes, and the daemon logs a warning at most once a minute. Each open console tab holds one connection. Over the `http_preview_server` cap, new connections get `503` with `Retry-After` too. Both `max_connections` caps are read for every new connection, so a change made in the web console applies at once; the minimum is 1.

The web service itself is managed by `vaulthalla-web.service` and normally listens on localhost for Nginx proxying.

### Device Listener

The device listener serves Vaulthalla Desktop directly (TLS 1.3 with pinned keys on both sides; no Nginx):

::docs-table[Device listener]{#device-listener-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `device_server.enabled` | `true` | Serve paired devices. |
| `device_server.port` | `36972` | Listen port. |
| `device_server.remote` | `false` | Listen on every interface instead of loopback only. Changed with `vh device remote enable\|disable`. |
| `device_server.max_connections` | `256` | Concurrent device connections. |
| `device_server.advertise.interfaces` | `true` | Tell paired devices the host's interface addresses. |
| `device_server.advertise.include_ipv6` | `true` | Include IPv6 interface addresses. |

It listens on loopback (`127.0.0.1`, and `::1` when available) until `remote` is on, then on every interface, IPv4
and IPv6 (`[::]`, or `0.0.0.0` where IPv6 is disabled). Change `remote` with `vh device remote enable|disable`
(super admins), which rebinds the listener at once and writes the value here; there is no host setting.

```yaml
device_server:
  advertise:
    interfaces: true
    include_ipv6: true
    exclude_interfaces: ["docker*", "br-*", "veth*", "virbr*", "podman*", "cni*", "flannel*", "lxc*"]
    hostnames: []
    public: []
```

`advertise` decides what paired devices are told about where to reach the listener: interface addresses (`interfaces`,
`include_ipv6`, minus interfaces matching `exclude_interfaces` globs; the list above is the default), extra LAN names
(`hostnames`), and addresses that reach it from outside (`public`: `host`, optional `port` (default: the listener's)
and `kind` `lan`, `vpn`, `wan` (default) or `passthrough`). The node never looks up its public address itself. A
malformed entry stops the daemon from starting, with a message naming it. Host names under `public` must be DNS-only
records (a Cloudflare-proxied name can't carry device connections). See [Paired Devices](/admin/devices) and
[Direct Device Connections](/admin/direct-connections).

### Resumable Uploads

Resumable uploads (`/upload/sessions`, used by Vaulthalla Desktop and the web console when the server offers them)
keep their state across restarts and resume at the byte:

::docs-table[Resumable uploads]{#transfer-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `transfer.part_default_bytes` | `67108864` | Suggested part size (67.1 MB). |
| `transfer.part_min_bytes` | `1048576` | Smallest part but a file's last (1.05 MB). |
| `transfer.max_part_bytes` | `536870912` | Largest part on the device listener (537 MB; at most 4294967296). |
| `transfer.max_parts_in_flight` | `4` | Concurrent part requests per session, 1 to 16; more get `429`. |
| `transfer.max_file_bytes` | `0` | Largest file any upload may have: the web console, Vaulthalla Desktop, `vh fs put` and AI apps. `0` means 5 TB, as large as an object in a bucket can be. |
| `transfer.max_session_files` | `4096` | Files per upload session. |
| `transfer.commit_workers` | `2` | Workers that seal and commit uploaded files, 1 to 8. |
| `transfer.session_idle_ttl_hours` | `24` | A session expires this long after its last part. |
| `transfer.session_max_age_hours` | `168` | ...and at the latest this long after it began. |
| `transfer.http.max_part_bytes` | `67108864` | Largest part on the web listener (browsers and share links, through the proxy). |

Behind Cloudflare's proxy keep `http.max_part_bytes` under the plan's request body limit: at or below 95000000 on
Free or Pro (Cloudflare's documented limit there is 100 MB). Values must satisfy `part_min_bytes <=
part_default_bytes <= max_part_bytes <= 4294967296` and `part_min_bytes <= http.max_part_bytes <= max_part_bytes`;
otherwise the daemon refuses to start and the console refuses the change. Parts are encrypted as they arrive and wait
in `<state>/.upload-spool/` (`/var/lib/vaulthalla/.upload-spool` on Linux; ciphertext only, outside every vault)
until the file is sealed and committed; an expired session's spool is removed. How uploads behave for browsers, share
links and proxies: [Uploads](/web-console/uploads).

### S3 Gateway

The S3-compatible gateway is a separate runtime service and is disabled by default:

::docs-table[S3 gateway]{#s3-gateway-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `s3_gateway.enabled` | `false` | Run the gateway. `vh s3-gateway enable\|disable` sets it. |
| `s3_gateway.host` | `127.0.0.1` | Listen address. Loopback: clients reach it over HTTPS through the proxy. |
| `s3_gateway.port` | `39000` | Listen port. |
| `s3_gateway.require_sigv4` | `true` | Require AWS Signature Version 4 on every request. |
| `s3_gateway.allow_path_style` | `true` | Accept path-style requests (`/bucket/key`). |
| `s3_gateway.allow_virtual_hosted_style` | `true` | Accept virtual-hosted-style requests (`bucket.host/key`). |
| `s3_gateway.default_upstream_profile` | — | The [upstream profile](/s3-gateway/buckets#upstream-profiles) a `CreateBucket` uses for credentials set to follow the server default; empty (`""`) means none. |
| `s3_gateway.reapply_upstream_profile_changes` | `true` | Apply a profile's changed sync strategy or conflict policy to the buckets already created from it, for credentials with no choice of their own. |
| `s3_gateway.multipart.min_part_size` | `5MiB` | Smallest multipart part but the last (at least `5MiB`, which is S3's own limit). |
| `s3_gateway.multipart.abort_after_days` | `7` | Incomplete multipart uploads are aborted after this many days (at least 1). |

To enable it and pick an endpoint, see [S3 Gateway Setup](/s3-gateway/setup); read it before enabling the gateway on a network interface.

`require_sigv4` should stay enabled outside development. When it is disabled, the gateway accepts a development-only auth context only if `dev.enabled` is true or the configured host is loopback. Production listeners should use real gateway credentials with explicit scope and normal Vaulthalla RBAC.

Clients can use the direct listener, or the managed Nginx dedicated S3 hostname. Client commands are in [S3 Gateway Clients](/s3-gateway/clients).

The public S3 hostname is path-style reverse-proxy mode. SigV4 signs ordinary S3 paths such as `/bucket/key`; Nginx preserves the signed URI and marks the request as path-style-only so the router does not infer a bucket from the public host. `s3_gateway.multipart.part_dir` is no longer a valid setting; multipart parts use a Vaulthalla-owned hidden backing path with opaque per-upload directories.

A credential that follows a `default_upstream_profile` that isn't set gets an error, not a local vault.

```yaml
s3_gateway:
  synthetic_local_request_cost_usd:
    list: "0.00000001"
    head: "0.00000001"
    get: "0.00000001"
    put: "0.00000001"
    delete: "0.00000001"
    copy: "0.00000001"
    downloaded_gb: "0.00000000"
    uploaded_gb: "0.00000000"
```

`synthetic_local_request_cost_usd` (the defaults are shown) is used only for S3 gateway credentials with local/cache budget enforcement enabled. It gives pure local buckets, metadata hits, cache hits, and sync-deferred gateway writes/deletes a nominal gateway-local cost for `gateway_credential` budgets without touching provider/vault/global upstream budgets.

## Database

The database section controls PostgreSQL connection shape:

::docs-table[Database]{#database-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `database.host` | `localhost` | PostgreSQL host. |
| `database.port` | `5432` | PostgreSQL port. |
| `database.name` | `vaulthalla` | Database name. |
| `database.user` | `vaulthalla` | Database role. |
| `database.pool_size` | `24` | Pooled connections the server opens at startup, 4 to 256. |

`pool_size` values outside 4 to 256 are clamped, with a warning in the log. Keep it at least `sync.worker_threads` +
`sync.max_concurrent_passes` (16 on a 12-core host with the defaults) plus room for FUSE and the listeners; the server
warns at startup when it is lower. PostgreSQL's own `max_connections` (100 by default) must cover every pool that
connects to it.

Use these setup commands rather than editing secrets directly:

```bash
sudo vh setup db
sudo vh setup remote-db --host <host> --user <user> --database <name> --password-file <path>
```

## Sealed Secrets

The master secrets are sealed to the machine (a TPM on Linux, the Secure Enclave on macOS). These settings are read from `config.yaml` only, never from the console:

::docs-table[Sealed secrets]{#secrets-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `secrets.require_hardware` | `false` | `true` refuses to seal or unseal unless a hardware TPM or the Secure Enclave protects the secrets (no swtpm, no files). |
| `secrets.tpm_pcr_policy` | `none` | `pcr7` binds secrets sealed from now on to TPM PCR 7 (the secure-boot state), so they open only while it is unchanged. Existing secrets are rebound only by `sudo vh secret reseal --pcr7`. Linux TPM only: the Secure Enclave is unaffected. Any other value is refused at start. |
| `secrets.allow_development_file_backend` | `false` | macOS without a usable Secure Enclave: allow plain 0600 key files. Development only. |

See [How Secrets Are Sealed](/vaults/secrets-and-key-export#how-secrets-are-sealed) and [Bind Secrets To Secure Boot](/vaults/secrets-and-key-export#bind-secrets-to-secure-boot-tpm-pcr-7) before enabling `pcr7`: a firmware update locks bound secrets until they are restored.

## Authentication

::docs-table[Token lifetimes]{#auth-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `auth.access_token_expiry_minutes` | `60` | Lifetime of an access token. |
| `auth.refresh_token_expiry_days` | `7` | Lifetime of a refresh token. |

Changing token lifetimes affects web and API sessions. Use short access tokens and rotate secrets deliberately.
`auth.token_expiry_minutes` is the old name of the access token key; it is still read, with a deprecation warning,
when the new one is absent.

### Passkeys (WebAuthn)

Passkeys and security keys are bound to the host name people open the console at, the *relying party ID*. Vaulthalla
never derives it from request headers, so a misconfigured reverse proxy can't widen it: you set it here or in
**Settings › Security › Passkeys / security keys**.

```yaml
auth:
  webauthn:
    rp_id: vault.example.com
    rp_name: Vaulthalla
    origins:
      - https://vault.example.com
```

::docs-table[Passkeys]{#webauthn-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `auth.webauthn.rp_id` | — | A lowercase host name, never an IP address (browsers refuse passkeys for IP addresses, so a console reached only by IP can't use passkeys). Internationalized names use their `xn--` form. Empty (`""`, the default) leaves passkeys unavailable. |
| `auth.webauthn.rp_name` | `Vaulthalla` | The name authenticators show, 1 to 64 characters. |
| `auth.webauthn.origins` | `[]` | The exact console origins, `https://host` or `https://host:port`, whose host is `rp_id` or a subdomain of it; `http://localhost:<port>` is allowed for development. Write them as the browser shows them: lowercase, no path or trailing slash, and no `:443`. Required when `rp_id` is set, at most 16. |

The daemon refuses to start, and the settings page refuses to save, when these rules are broken.

:::callout[Changing rp_id]{variant="warning"}
Each passkey belongs to the `rp_id` it was registered for. After a change, passkeys registered for the old one no
longer work. They are kept, not deleted; their owners sign in another way and register new ones.
:::

### Multi-factor sign-in (MFA)

::docs-table[Multi-factor sign-in]{#mfa-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `auth.mfa.policy` | `admins` | Who must sign in with a second factor (a passkey or an authenticator app): `optional`, `admins` or `all`. |
| `auth.mfa.admin_webauthn_only` | `false` | The accounts the `admins` policy names may use passkeys only, not authenticator apps. |
| `auth.mfa.admin_device_bound_only` | `false` | ...and only passkeys that never leave their device; implies `admin_webauthn_only`. |
| `auth.mfa.recovery_cooldown_hours` | `24` | How long sensitive actions wait after a recovery-code sign-in or an MFA reset, 1 to 168. |
| `auth.mfa.step_up_ttl_seconds` | `300` | How long confirming a sensitive change (step-up) lasts, 60 to 900. |

- `policy`: `admins` (the default on new and upgraded installs) covers the super admin and every account whose role
  may manage users, admins, roles, settings or encryption keys; `all` covers every account; `optional` covers nobody,
  except accounts an administrator marked **Require MFA** (`vh user mfa require`). An account that has a factor is
  always asked for it.
- Raising the policy takes effect at each session's next request: a session signed in with a password alone is
  signed out, and its next sign-in is the guided setup. Nothing is grandfathered.
- `admin_device_bound_only` allows security keys and platform passkeys that don't sync, not synced ones such as
  1Password or iCloud Keychain. Both admin flags need passkeys configured (`auth.webauthn.rp_id`), or the daemon
  refuses the setting. An administrator whose only factor becomes disallowed is signed out and sets up an allowed one
  at the next sign-in.
- `recovery_cooldown_hours` covers key export, device approval, account and role administration, secrets and
  settings changes.

How the policy, step-up, recovery and lockout behave is described in [Multi-Factor Sign-In](/admin/mfa).

Changing the policy, the two admin flags or `auth.webauthn.rp_id` is a settings change (it asks for a step-up),
recorded as `auth.mfa.policy.change` in the [audit trail](/admin/audit-trail). Weakening it (a lower policy, an
admin flag turned off, a changed `rp_id`) is also emailed to `operator_emails.recipients.security`.

### Idle Sign-Out

Web-console users are signed out after a period without using the console:

::docs-table[Idle sign-out]{#idle-sign-out-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `services.connection_lifecycle_manager.idle_timeout_minutes` | `30` | Minutes without input before a web-console sign-in is revoked; `0` turns idle sign-out off. |
| `services.connection_lifecycle_manager.sweep_interval_seconds` | `60` | How often open connections are checked (at least 15). |

Only real input counts: keyboard, pointer and scrolling in an open console tab. Background activity (pages refreshing their data, reconnects, token renewal) never keeps a session alive, and the server keeps the time itself. Once a session has been idle for longer than the timeout, its sign-in is revoked: the page shows the sign-in screen, and reloading or reopening the console doesn't sign in again until the password is entered. Several tabs of one sign-in count as one, so working in any of them keeps all of them signed in.

Vaulthalla Desktop (paired devices) and share links aren't affected. Change the value in `config.yaml` or under **Settings › Background services › Connections** in the web console. A change made in the console applies right away, also to people who are already signed in.

## Sharing

Sharing settings decide which share links can be created and opened:

::docs-table[Sharing]{#sharing-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `sharing.enabled` | `true` | Every share link. |
| `sharing.enable_anonymous` | `true` | Public links: anyone with the URL. |
| `sharing.enable_email_validated` | `true` | Links whose recipients verify an invited email address. |
| `sharing.public_urls` | `[]` | Where other people reach this server, such as `https://files.example.com`. A list, up to 16; links and gifts start with the first, and a link can be given any other. Without one they have the address you use when you make them. See [Where Links Open](/sharing#where-links-open). |
| `sharing.enable_max_share_bandwidth` | `false` | Refuse what this server hands out for [linked servers](/mirroring/proxy-mirror#a-quota-on-the-public-server) once links and gifts have used up the volume below. Its own links are counted, and never refused. |
| `sharing.max_share_bandwidth_period` | `1d` | `1d`, `1w` or `1m`: the last 24 hours, 7 days or 30 days. `m` is a month here, not a minute. |
| `sharing.max_share_bandwidth_volume` | `3T` | What visitors may download and upload in that time, such as `50G`. `0` is refused: switch the quota off instead. |

Turning a switch off also stops links of that kind that were already handed out; turning it back on restores them. `enable_email_validated` was called `enable_public_links` before; the old name is still read, with a deprecation warning, and the new name wins if both are set. See [Sharing](/sharing#turning-sharing-off).

## Vault Defaults

New vaults start from these settings when the request doesn't name its own:

::docs-table[Vault defaults]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.s3.default_remote_sync_strategy` | `hybrid` | Sync strategy for a new S3/R2 vault created without `--sync-strategy` (or the web form's choice). `hybrid`: each file and folder at the top is stored on disk or in the cloud, and new ones start on disk; a vault without upstream encryption gets `cache` instead. `cache`: the bucket is indexed and files are fetched when they are opened. `mirror`: everything is on this server and in the bucket; `sync`, its old name, is still read. |
| `vaults.s3.default_remote_conflict_policy` | `auto` | What a new S3/R2 vault without upstream encryption does when a file changed here and in the bucket: `auto` (the newer one wins), `keep_local`, `keep_remote` or `ask`, which lets the file wait for a decision (`vh sync resolve` or the console's Sync conflicts page). `keep_newest` is still read, as `auto`. See [Conflict setting](/vaults/sync#conflict-setting). |

Existing vaults keep their own settings; change them with `vh vault sync set` or the vault's **Sync** tab. An unknown value is a configuration error and the daemon refuses to start until it is fixed. Before these keys moved here they were `s3_gateway.default_remote_sync_strategy` and `s3_gateway.default_remote_conflict_policy`; the old keys are still read (with a deprecation warning) when the new ones are absent, and an invalid old value is ignored. See [Sync Policies](/vaults/sync).

## Service Discovery

Linked servers can tell each other where a signed price catalog is available. In **Settings > Service discovery**, a super admin can set two limits for the whole server. Both count links from the server offering the catalog. Each accepts an integer from 0 to 16.

::docs-table[Service discovery]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `discovery.max_hops` | `3` | How far announcements and catalog replies may travel. A relay can shorten the original limit. Set to `0` to stop sending both. |
| `discovery.price_autodiscovery` | `false` | Allow automatic API-only pairing through individually authorized neighbors. The default requires manual pairing. |
| `discovery.price_pair_max_hops` | `3` | This server’s automatic API pairing radius. Both ends enforce their own limit. Zero disables automatic pairing. |
| `discovery.price_max_hops` | `3` | Maximum route length for peer price reads. Set to zero to keep recommendations without fetching. |
| `discovery.accept_max_hops` | `3` | The longest route this server accepts. Set to `1` for direct neighbors only or `0` to ignore incoming announcements. |

For example, if A offers a catalog to B and B tells C, C sees two hops. With an acceptance limit of one, C ignores that offer. C can still announce its own catalogs. Set both limits to zero to turn discovery off.

Each announcement carries the publisher key ID, reported distance, hop limit and remaining lifetime. It expires within two minutes. A peer can misreport distance. An announcement grants no access and cannot make a publisher trusted. Linked servers can request signed catalogs over these routes. Each server along the way must already trust the publisher. A relay verifies the signatures and keeps a copy in memory until the first price expires. It checks the route and limits again before sharing that copy.

A server that needs prices tries a direct neighbor first, then longer routes within its limit. If a peer sends an invalid catalog or lacks prices for a needed provider, the server tries another route. It contacts the configured HTTP source only when its pricing policy allows that fallback. Full Sovereignty excludes the hosted price publisher’s catalogs even when a neighbor offers them.

Receiving a relay request does not change which prices the server uses for estimates. Disabling pricing or leaving the pricing source undecided stops both announcements and catalog transfers.

### Choosing price links

In **Linked servers**, check the publisher fingerprint and hop count. With automatic pairing off, select **Review low-trust link** on a recommendation or link the publisher manually. Compare the code on both servers. An API-only pair can exchange signed prices. Vault and identity access still require a separate full-trust handshake.

For automatic links, enable **Automatically pair with price publishers** under **Service discovery** on each participating server. Choose **Introductions** for each neighbor that may help establish links. A newly paired device has no introduction permissions. The equivalent terminal commands below show a consumer, intermediary and publisher.

```sh
# Consumer X requests introductions from Z (peer 1).
vh peer introduce 1 private --request --radius 2
# Intermediary Z authorizes forwarding on both existing links.
vh peer introduce 1 private --relay
vh peer introduce 2 private --relay
# Publisher K accepts introductions from Z (peer 1 on K).
vh peer introduce 1 prices.example.org:36972 --accept --radius 2
```

Each command replaces that peer's grants. Participating neighbors can see device fingerprints, the publisher ID and any address offered for pairing. Only give these permissions to neighbors you trust to report addresses and distance honestly. Both endpoints check their own routes and limits before accepting a direct handshake. A radius of one prevents friend-of-a-friend pairing. Automatic approval is restricted to prices, which can affect estimates and budgets. A full-trust neighbor's own price key also requires the request grant when using this policy.

Use `vh peer info 1` to inspect the grants and `vh peer introduce 1 off` to withdraw them. Existing pairs remain until unlinked. A policy-approved pair cannot introduce further automatic links. Losing the direct publisher connection or its live offer stops use of a key learned only through that pair.

## Pricing And Storage Rates

Cost estimates for S3, R2 and Backblaze B2 vaults (price budgets, recovery cost reports, sync dry runs) are computed on the server from a signed price catalog. Estimates are public list prices, not your invoice: they leave out negotiated discounts, account-wide free tiers and taxes.

::docs-table[Pricing]{#pricing-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `pricing.enabled` | `true` | The advanced administrative switch. `false`: no price catalog is fetched or used, and the server's own price bot does not run. |
| `pricing.source_policy` | — | Where the server may get prices from: `sovereign` or `sovereign_with_cloud_fallback`. Unset: not chosen yet. |

The other `pricing.storage_rates_api` keys:

::docs-table[Price catalog source]{kind="fields"}
| Key | Default | Meaning |
| --- | --- | --- |
| `base_url` | Valkyrian Labs' hosted price bot | The remote source: the server fetches `{base_url}/v1/catalog.bundle.json`. |
| `timeout_ms` | `5000` | Timeout of each request. |
| `signature_public_key_path` | unset | The Ed25519 public key (PEM) of an independent price publisher you run. When set, it is the only key `base_url` is trusted through, and its catalogs are `independent`. |
| `fallback_artifact_base_urls` | `[]` | Mirrors of the same signed bundle, tried in order when `base_url` fails. |

### Pricing Source

`pricing.source_policy` decides which publishers' catalogs the server may fetch and use:

::docs-table[Pricing source policy]{kind="generic"}
| Value | Choice | Prices come from |
| --- | --- | --- |
| unset | Not chosen yet | Nowhere. Nothing is fetched or used, and estimates say a pricing source has not been chosen. |
| `sovereign` | Full Sovereignty | This server's own price bot, and any independent publisher you configure. No prices from Vaulthalla Cloud, directly or through another server. |
| `sovereign_with_cloud_fallback` | Sovereignty with Cloud Fallback | The same, and Vaulthalla Cloud's signed price catalog while this server has no current prices of its own. |

Every install starts with no choice, and so does a server upgraded from a release without this setting: it does not start contacting anything. The server asks when the first S3 vault is created or a remote is attached: `vh vault create` and `vh vault remote attach` ask on a terminal (Full Sovereignty is the default answer, `--pricing-source sovereign|cloud-fallback` answers in advance), and the console's new-vault form asks with Full Sovereignty selected. Scripts and API calls are never blocked: the vault is created, nothing is chosen, and the health finding **A pricing source has not been chosen** stays until you choose. Choose or change it any time with `vh pricing source set sovereign|cloud-fallback`, in the console (**Settings > Price catalog**), or in `config.yaml` for unattended installs. Only super admins choose, and choosing a source turns on no budget and no enforcement.

A catalog cached while Cloud Fallback was chosen stays on disk under Full Sovereignty and is never used.

### Managed Price Bot

Under either choice the server can run its own price source, `vaulthalla-price-bot` (`/usr/bin/vaulthalla-price-bot`, from the `vaulthalla-price-bot` package, which `vaulthalla` depends on). It runs as a child of `vaulthalla.service` only while pricing is enabled, a source is chosen and the server has an S3 vault the catalog prices; otherwise it is stopped and not started. Installing or upgrading either package starts, enables and restarts nothing.

- **What it fetches.** Only the official pricing of the providers your S3 vaults use (`PRICE_BOT_PROVIDERS`), once a day. When that set changes, the price bot is restarted with the new one.
- **Its key.** It signs what it publishes with an Ed25519 key the server generates on first need and seals like its other secrets (TPM2 or the managed swtpm; slot `price_catalog_publisher`). The key reaches the price bot only through an inherited pipe, never a file, and no command exports it. This server trusts it as an `independent` publisher. A super admin can print the public verification key with `vh peer publisher-key`. A direct price pair can obtain the public key over its authenticated session. Independent HTTP sources still need their own configured key. If the sealed key exists but cannot be read, the server says so and never replaces it.
- **What the server uses.** Each release the price bot publishes is verified under that key exactly like a fetched catalog (every signature and hash, the 16 MiB limit, an older catalog refused) and cached beside the others. It then competes like any catalog: the freshest prices the policy permits win.
- **Where it lives.** `<data directory>/price-bot/state` and `…/public` (`/var/lib/vaulthalla/price-bot` on Linux), mode 0700, owned by the `vaulthalla` account.
- **Standby.** A direct neighbor can offer to scrape prices for the group. Both servers must support standby. The server with the earlier start time takes priority, with the publisher key ID breaking ties. This server only pauses its bot after it has verified a catalog from that neighbor under an independent key you configured or accepted on a direct price link. The catalog must cover every needed profile, have no failed checks for those profiles and have more than 12 hours left before expiry. The local bot resumes if the link closes, the offer is withdrawn, the catalog no longer qualifies or 90 seconds pass without renewal. Separate groups can run their own bots during a network split.
- **Supervision.** The executable must be a root-owned regular file that neither group nor others can write, in directories only root can write; its `contract` must be runtime contract 1 with a catalog bundle of schema 1.x and must say that it confines itself (Landlock and seccomp), or it is not started. A price bot that cannot confine itself on this host (exit 77: the kernel lacks Landlock or seccomp) fetches nothing and is not restarted until the executable changes or the server restarts. A crash restarts it after 5 seconds, doubling to 10 minutes (reset after 10 minutes of healthy running). A configuration or usage refusal (exit 78 or 64) is not retried until the executable or its configuration changes. Another process holding its lock (exit 75) is retried after 5 minutes. A price bot whose `health.json` has not been updated for a day and 3 hours is stopped and restarted. A package upgrade while it runs is picked up without restarting the server: when the new executable is compatible the price bot is restarted on it, otherwise the running one is kept and the problem reported. On server shutdown it gets SIGTERM and, after 10 seconds, SIGKILL; it never outlives the server.
- **Fallback.** Under Sovereignty with Cloud Fallback, the hosted catalog is fetched only while the server has no current catalog of its own, or its price bot is not installed, cannot run, is restarting after a stop or failed its latest cycle.
- **macOS.** The price bot is not packaged for macOS: a macOS server reports it as not installed, and under Full Sovereignty can use independent publishers through configured keys or direct price links. The server package includes the optional Cloud public key.

`vh pricing status` shows its state (not installed, not needed, standby, starting, running, backing off or refused, with the reason), its version and runtime contract, its process id, when it last published and how it last exited. The health findings **This server's own price bot cannot run**, **…keeps crashing** and **…refused its configuration** are raised while it is needed.

`vh pricing status` (ws `pricing.status`) shows the policy, the active catalog (its publisher's key id and whether it is `hosted` or `independent`), when it was published and expires, each provider's last confirmed prices, this server's own price bot, and whether prices are current, stale or unavailable, and why.

### What A Fetch Reveals

The server fetches only when its policy allows the configured source and it has an S3 vault the catalog prices (and, for the hosted catalog, only while it has no current catalog of its own); otherwise it makes no request at all. It then fetches one file once a day, `{base_url}/v1/catalog.bundle.json`, the same file for every server: the request carries nothing about your providers, regions, vaults or usage. The source sees your server's address. Full Sovereignty never asks a `vaulthalla.cloud` price source, however it is configured.

### Verification And Expiry

The bundle holds the catalog's exact signed files: a manifest, every profile and their detached Ed25519 signatures. The manifest must verify under the packaged Cloud public identity, an explicitly configured key or an authorized independent publisher's key. The daemon can rotate its profile signing key on every publication. Each profile must match its signed hash and verify under the key in that authenticated manifest. A manifest without a profile key requires the publisher's signature on each profile. The bundle must hold every profile the manifest lists and nothing else, and may not exceed 16 MiB. An HTTP response, including `/v1/public-key`, cannot grant publisher trust. A catalog older than the one cached from the same publisher is refused. A bundle that fails any check never replaces or removes the cached catalog. The verified files and the bundle's exact bytes are cached under the server's data directory, one directory per publisher.

A catalog is valid for 72 hours from publication; fetching it again does not extend that. Past its expiry, estimates still give figures, marked **STALE** with the reason (`the price catalog expired at …`). When a provider's latest price check failed at the source, its last confirmed prices are used and the estimate says since when (`… prices last confirmed …`). A cost that cannot be estimated is shown as unknown, never as zero.

### Turning Pricing Off

`pricing.enabled: false` is an administrative switch, not one of the choices above: the price catalog service stays idle and makes no request, the server's own price bot is stopped and not started again, cached catalogs stay on disk but are not used, and every estimate says pricing is administratively disabled. Unrelated storage keeps working, and price budgets in `enforce` mode refuse the work they can no longer price (see [Price Budgets](/cost-control/price-budgets#when-prices-are-unavailable)). The setting lives in `config.yaml`, so it survives restarts and upgrades.

If you enforce price budgets, review catalog freshness policy and verification requirements in [Price Budgets](/cost-control/price-budgets).

S3 gateway per-key budgets use the same price-budget service and pricing catalogs. Remote-backed gateway operations evaluate global, provider, vault, gateway credential, and gateway credential/vault policies before upstream-costing work. Local-only gateway buckets do not consume remote provider price budgets.

## Logging

File and folder names can be sensitive in their own right: a patient's name, a case number, a client. By default, log lines in `vaulthalla.log` and `audit.log` name a file by its entry id (`entry 42`). A path that has no entry yet (a failed create, for instance) appears as an opaque tag such as `path#3f9a1c2e5b7d0a46`.

::docs-table[Logging]{#logging-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `logging.file_paths` | `ids` | How log lines name files: `ids` or `full`. |

- `ids` (the default): entry ids and tags only. A tag stays the same for one path while the daemon runs, so you can follow one file through the log. The tag's key is random for each run and never stored, so a tag can't be matched against guessed names.
- `full`: adds the vault path after the id, for example `entry 42 (/Reports/q3.pdf)`. Use it only on hosts that hold nothing sensitive.

Config files written before this setting existed get `ids`. To look up an id, use `vh fs` or the console.

The console keeps names out of web server logs too. It addresses files by entry id in download and preview URLs, and share links carry their token after `#` (`/share#vhs_…`), which browsers never send to the server.

## Audit Trail

The tamper-evident audit trail in the database ([Audit Trail](/admin/audit-trail)):

::docs-table[Audit trail]{#audit-trail-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `auditing.trail.retention_days` | `2190` | Days audit events are kept (six years), at least 30. |
| `auditing.trail.head_interval_minutes` | `15` | How often the chain head is signed, 1 to 1440. |
| `auditing.trail.syslog` | `false` | Also send audit events to the local syslog. |
| `auditing.trail.syslog_facility` | `authpriv` | The syslog facility: `auth`, `authpriv` or `local0` to `local7`. |

## Sync Audit Retention

Sync event audit settings control how long a server keeps its sync runs:

::docs-table[Sync audit retention]{#sync-audit-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `sync.event_audit_retention_days` | `30` | Days sync runs are kept, at least 7. |
| `sync.event_audit_max_entries` | `5000` | How many runs that succeeded are kept, the newest of all vaults, at least 1000. Runs that ended any other way stay for the days above, for each vault its newest this many; so does the last success of each vault and bucket. |

Short retention reduces database growth but can remove useful sync troubleshooting context.

## Sync Concurrency

::docs-table[Sync concurrency]{#sync-concurrency-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `sync.worker_threads` | `0` | Operations that run at once across all vaults. `0` means one per CPU core (at least 4, at most 64). |
| `sync.max_concurrent_passes` | `4` | Sync passes that run at once; further due passes wait their turn. |

A sync pass plans what a vault needs and hands each upload, download and delete to the sync worker threads, then waits
for them. Passes run on threads of their own (`max_concurrent_passes` of them), so they never take a worker an
operation needs. Operations mostly wait on the network, so one worker per CPU core is the default. Both are read at
startup. More workers need more database connections: see `database.pool_size`.

## Disk

::docs-table[Disk]{#disk-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `disk.keep_free` | `auto` | What always stays free on the disk that holds the vaults' files: a share of it (at most `50%`), a size (`20GB`), or `auto`, which is 5 GB, or 5 % of a disk smaller than 100 GB. |

Below it, uploads and other new files are refused, and downloads from buckets and copies of linked servers' vaults wait.
Reading, deleting, emptying the trash and signing in go on. A server that is already below it after an upgrade starts and
works the same way. It is measured on the real disk and doesn't take anything from a vault's quota. Read at startup. See
[When the disk is low](/vaults/trash#when-the-disk-is-low).

## Trash

::docs-table[Trash]{#trash-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `trash.keep` | `24h` | How long a deleted or replaced file can be restored, in every vault without a time of its own (`vh trash keep`): minutes, hours or days (`90m`, `2h`, `7d`), or `off`. At most a year. A vault with a bucket keeps them for at least an hour, also with `off`. What was replaced or deleted in a bucket itself stays for at least 24 hours. |
| `trash.max_size` | `5%` | The most the trash of all vaults together may take of this server's disk: a share of the disk (`5%`), a size (`200GB`) or `off`. |
| `trash.low_space` | `10%` | While less of the disk is free than this, the trash is emptied early, the oldest files first: a share of the disk (at most `50%`) or a size (`50GB`). |
| `auditing.files_trashed.retention_days` | `60` | How long the record of a file is kept that has left the trash, at least 7. It has no say in how long a file can be restored. |

Applies within seconds and without a restart, however you change it: with `vh trash server`, in Settings > Trash, or in the
file. It also counts for files that are in the trash already, so a shorter time or a lower limit ends some of them with the
next sync. `vh trash server` and the console say first how many. See [The Trash](/vaults/trash).

## Vault Deletion

::docs-table[Vault deletion]{#vault-deletion-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.retention_window` | `1d` | A deleted vault is restorable this long; then its data is purged. |
| `vaults.tpm_retention_window` | `90d` | How long a deleted vault's sealed key is kept. |
| `vaults.s3.tpm_retention_window` | `180d` | Key retention for S3 vaults, whose data may stay in the bucket. |

Durations take `s`, `m`, `h`, `d` or `w`. Each deletion records its own deadlines, so a change applies to vaults deleted afterwards. "Delete now" skips `retention_window` but never shortens the key retention window. Settings saved from the web console apply immediately. See [Deleting And Restoring Vaults](/vaults/deleting-vaults).

## Vault Format Conversion

::docs-table[Vault format conversion]{#format-conversion-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.format_conversion.enabled` | `true` | Convert legacy-format content to VHF1 in the background. |
| `vaults.format_conversion.max_mib_per_second` | `32` | Sealed bytes read per second, in MiB; `0` means unlimited. |
| `vaults.format_conversion.max_cpu_percent` | `25` | Share of one CPU core, 1 to 100. |
| `vaults.format_conversion.pass_interval` | `10m` | How often a pass looks for work. |

The background conversion re-seals content stored in the legacy encryption format as VHF1 (see
[Encryption](/vaults/encryption#content-format-and-conversion)). The limits are averages: one file is converted at
full speed and the pause after it keeps the rate and CPU share under the limits. A pass over a vault with nothing left
costs two indexed counts. These keys are read from `config.yaml` at startup and are not changed from the web console.
Track progress with `vh vault format status all`.

## Vault Layout Migration

::docs-table[Vault layout migration]{#layout-migration-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.layout_migration.cleanup_wait_days` | `7` | Days old path-named objects stay untouched after the cutover, 1 to 365. |

`vh vault migrate-layout` moves an encrypting S3/R2 vault from path-named objects to opaque storage (see
[Encryption](/vaults/encryption#migrating-a-vault-to-opaque-storage)). After the cutover the old objects stay in the
bucket for `cleanup_wait_days`; only then may `--cleanup --confirm <vault name>` delete them. A migration keeps the
waiting period it started with. Read from `config.yaml` at startup; not changed from the web console.

## Remote Attach

::docs-table[Remote attach]{#remote-attach-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.remote_attach.max_passes` | `3` | How often changed files are sent again before the vault switches over, 1 to 20. |

`vh vault remote attach` turns a local vault into an S3/R2 vault in place (see
[S3 and R2 vaults](/vaults/s3-r2-vaults#attaching-a-bucket-to-a-local-vault)). The vault stays in use while its files
are uploaded; files that change meanwhile are sent again, up to `max_passes` times. After that the vault switches to
its bucket, and anything still newer on disk uploads with its first sync pass. Read from `config.yaml` at startup; not
changed from the web console.

## Smart Versioning

::docs-table[Smart versioning]{#smart-versioning-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.smart_versioning.limit_gb` | `25` | How much of this server's disk, for all vaults together, may hold the versions it keeps of files that were changed or deleted in their bucket without Vaulthalla, 0 to 1048576. Nothing is reserved. `0` keeps nothing for such changes. |

It counts in vaults whose conflict setting is `auto` and that keep no versions. See
[Smart Versioning](/vaults/sync#smart-versioning).

## Opaque Vaults

::docs-table[Opaque vaults]{#opaque-vault-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `vaults.opaque.max_retained_generations` | `5` | As a host: the most manifest generations kept of an opaque vault hosted here, 1 to 1000. |
| `vaults.opaque.retained_generations` | `5` | As a key owner: the manifest generations this server asks each opaque copy of its own vaults to keep, 1 to 1000. |

A server plays either role, or both. **As a host**, it keeps an opaque vault as ciphertext only, for a key owner on
another server (`vh vault opaque`, see the [CLI reference](/cli/vault)). The key owner states how many manifest
generations to keep; this server keeps the smaller of that number and `max_retained_generations`, and drops older
generations as new ones arrive. The vault's objects are never dropped this way: they go only when the key owner deletes
them. `vh vault opaque info` shows both numbers.

**As a key owner**, it offers its own vaults to linked servers as opaque copies (`vh mirror opaque`, see the
[CLI reference](/cli/mirror#vh-mirror-opaque)). Each offer states `retained_generations`, unless it gives its own number
(`--retention`); the host may keep fewer, never more. Both keys are read from `config.yaml` at startup; not changed from
the web console.

## Fixes

What the server does about causes of failed syncs it knows ([Automatic Fixes](/admin/automatic-fixes)):

::docs-table[fixes]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `fixes.automatic` | `true` | Apply what is safe by itself. Off: nothing is done by itself, and the same fixes are offered. |
| `fixes.rules.outage_cleared` | `true` | Sync again as soon as the provider answers again after an outage. |
| `fixes.rules.sign_in_again` | `true` | Sign in to AWS again with this server's certificate when AWS refuses the sign-in it has. |
| `fixes.rules.plan_again` | `true` | Sync again when another server wrote to the bucket during the sync. |
| `fixes.rules.use_region` | `true` | Offer the region AWS names for a bucket. Never applied by itself. |
| `fixes.rules.restart_sync` | `true` | Offer to restart a sync that has moved nothing for an hour. Never applied by itself. |

A rule that is off is neither done nor offered. Changes made in the web console (**Settings › Monitoring › Fixes**) apply at once.

## Stats Snapshots

Stats snapshot settings control dashboard trend collection and how long its history is kept:

::docs-table[stats_snapshots]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `stats_snapshots.enabled` | `true` | Collect dashboard trend data. |
| `stats_snapshots.runtime_interval_seconds` | `60` | Window of the persisted runtime, cache, FUSE and database samples. |
| `stats_snapshots.vault_interval_seconds` | `3600` | How often vault capacity, sync and activity snapshots are taken (at least 300). |
| `stats_snapshots.retention_days` | `30` | Snapshot rows (`stats_snapshot`) and raw samples (`stats_*_sample`) older than this are deleted. Minimum 1. |
| `stats_snapshots.rollup_5m_retention_days` | `30` | 5-minute trend rollups older than this are deleted. Dashboard windows of up to 7 days read this tier, so a value below 7 shortens those charts. Minimum 1. |
| `stats_snapshots.rollup_1h_retention_days` | `365` | Hourly trend rollups older than this are deleted. Longer dashboard windows (up to 30 days) read this tier. Never less than `rollup_5m_retention_days`; a smaller value is raised to it. |

The daemon purges once a day, starting shortly after it starts. Every key is optional: a missing key keeps the default shown here. Settings saved from the web console (**Settings › Health history**) apply at the next purge.

Earlier releases kept both rollup tiers for 365 days whatever the config said, so the 5-minute tier could grow to most of the database. The first purge after upgrading deletes that backlog, which can take a minute on a large install.

### Reclaiming Disk Space After The First Purge

PostgreSQL does not return the space of deleted rows to the filesystem: autovacuum marks it reusable for new rows, so the table stops growing, but its file stays the same size. To shrink it once after upgrading, rewrite the table during a maintenance window. Check the size first:

```bash
sudo -u postgres psql vaulthalla -c "SELECT pg_size_pretty(pg_total_relation_size('stats_metric_rollup'));"
```

`VACUUM (FULL)` rewrites the table and its indexes. It takes an exclusive lock, so stats writes from the daemon wait until it finishes, and it needs free disk space for a full copy of the table's remaining rows:

```bash
sudo -u postgres psql vaulthalla -c "VACUUM (FULL, ANALYZE, VERBOSE) stats_metric_rollup;"
```

Where `pg_repack` is installed (the `postgresql-<version>-repack` package, and `CREATE EXTENSION pg_repack;` in the database), it does the same rewrite while holding the exclusive lock only briefly at the start and end:

```bash
sudo -u postgres pg_repack --dbname=vaulthalla --table=public.stats_metric_rollup
```

Vaulthalla never runs either one itself. Use your database's name if it isn't `vaulthalla`. You only need to do this once: later purges remove a day's worth of rows at a time, and new rows reuse that space.

Dashboard backup/recovery readiness indicators should be treated as policy/status signals, not proof that backup work has run.

## Rich Previews

Every key in this section is optional. Existing installs need no edits: a missing key keeps the default shown here, and upgrades never rewrite `config.yaml`. The shipped default config lists the `preview` keys commented out. The daemon reads them at startup, so restart the daemon after changing one.

### Derived Cache And Thumbnails

::docs-table[Derived cache and thumbnails]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `caching.max_size` | `10GB` | Total size of the derived-artifact cache across all vaults: thumbnails, rendered PDF pages and image previews, video posters, converted STEP models and media transcodes. Least-recently-used artifacts are evicted past this size and regenerated on demand. Derived artifacts are encrypted with the vault key and are not charged to vault quotas. |
| `caching.thumbnails.sizes` | `[128, 256, 512]` | File-list thumbnail sizes in pixels. All sizes are rendered from one decode of the source; sizes outside 16 to 2048 are ignored. |
| `caching.thumbnails.expiry_days` | `30` | Derived artifacts not used for this many days are deleted (and regenerated if needed again). |

`caching.thumbnails.formats` is still accepted but no longer consulted: which files get thumbnails is decided per file type by the daemon (raster images and PDFs).

### Preview Settings

::docs-table[Preview settings]{kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `preview.max_render_pixels` | `64000000` | Largest image or PDF page (source pixels, checked from the file header before decoding) the server renders. Progressive JPEGs get half this budget, because their decoder buffers the full resolution. Allowed range 1,000,000 to 1,000,000,000. |
| `preview.media.integrity` | `optimistic` | How streamed bytes (downloads, media, models, text) are authenticated. `optimistic` starts serving at once and verifies the whole file's AES-GCM tag once per file version in the background; if verification fails, every stream of that version is cut off and later requests are refused until the file changes. `strict` verifies before the first byte is sent, which delays the start of large files. |
| `preview.media.remote` | `hydrate` | How the HTTP lanes read a file in an S3/R2 vault whose bytes are not stored locally. `hydrate` fetches the whole object once (counted against the vault's request and price budgets), verifies it and keeps the encrypted local copy. `ranged` fetches only the requested ranges, pinned to the object version; those bytes are not authenticated per range. `off` never fetches: such files answer "content unavailable". File-list thumbnails never fetch remote content under any setting, and a video poster never hydrates a whole video (under `hydrate` a cloud-only video has no poster; under `ranged` the poster reads only the ranges it needs). |
| `preview.media.hwaccel` | `auto` | Encoder for media transcodes. `auto` tries VAAPI, Quick Sync (`qsv`) and NVENC and falls back to software (libx264) on any failure; `software` never uses hardware; `vaapi`, `qsv` and `nvenc` prefer that encoder and still fall back to software. Hardware encoding has not been validated on real GPUs in this release. |
| `preview.media.transcode` | `on_demand` | `on_demand` lets users convert media their browser can't play (needs `vaulthalla-preview-media`). `off` disables server-side transcoding. |
| `preview.derive.helper_dir` | `/usr/lib/vaulthalla/helpers` | Where the optional converter helpers (`vaulthalla-preview-cad`; `vaulthalla-preview-media` and `vaulthalla-preview-raw` from the `vaulthalla-preview-media` package) are installed. Set it in `config.yaml` only: the web console and CLI settings writes refuse to change it. A helper runs only if it and every directory above it are owned by root and not writable by group or others; a missing or untrusted helper makes that conversion report "converter unavailable". |
| `preview.derive.max_concurrency` | `2` | Conversions running at once (1 to 64). |
| `preview.derive.max_queue` | `64` | Conversions waiting to run (1 to 100000). Past this, new requests get "busy" until the queue drains. |
| `preview.derive.max_ram` | `2GiB` | Address-space limit per conversion process (at least `256MiB`). |
| `preview.derive.max_cpu_seconds` | `300` | CPU-time limit per conversion process. |
| `preview.derive.wall_timeout_seconds` | `600` | A conversion still running after this many seconds is killed. |
| `preview.derive.max_output` | `512MiB` | Largest artifact a conversion may produce (for example a GLB or a transcode). |
| `preview.derive.failure_ttl_hours` | `24` | A failed conversion is not retried for this long, or until the file changes (0 to 8760). |
| `preview.text.max_edit_bytes` | `2097152` | Largest text file (and save body) the text editor may save, in bytes (1024 to 268435456). The web console opens text files up to 2.1 MB regardless. |

Numeric values outside their allowed range are clamped. An unknown value for one of the `preview.media` choices is a configuration error, and the daemon refuses to start until it is fixed.

The converters run as separate, sandboxed processes from optional packages; see [Optional Preview Packages](/linux/installation#optional-preview-packages). If previews fail but downloads work, see [General Troubleshooting](/troubleshooting/general-troubleshooting#previews-and-media).

## Operator Email

Operator email sections configure provider and recipients:

::docs-table[Operator email]{#email-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `email.enabled` | `false` | Send operator email. |
| `email.provider` | `none` | `resend` or `ses`; set the credentials with `vh email provider`. |
| `email.from` | `Vaulthalla <ops@example.com>` | The sender address. |
| `email.base_url` | — | The console address links in emails point to, such as `https://vault.example.com`. |
| `operator_emails.enabled` | `true` | Send the alert, weekly and security emails once email is set up. |

Recipients, the weekly recap, security alerts and alerting are under `operator_emails` too, and are easiest to change
with `vh email`. How SES signs in to AWS is under `email.ses` (`auth`, and `roles_anywhere` with the three ARNs); set it with
`vh email provider ses set`, which tests it first. See [Operator Emails](/admin/operator-emails).

## Filesystem Mount

```yaml
mount:
  mode: multiuser   # disabled | service_private | multiuser
```

`mount.mode` records which filesystem mount the operator intends. When the key is absent the build's default applies: `multiuser` on Linux (the FUSE mount at `/mnt/vaulthalla`), and `disabled` on macOS, where the server never mounts vaults (Finder access belongs to Vaulthalla Desktop). `service_private` is reserved for a mount only the service account uses and no platform provides it. On macOS, `multiuser` and `service_private` run as `disabled` with a `[config]` warning in the log rather than stopping the daemon. Any other value stops the daemon at startup rather than becoming a different mode. `vh status` shows the configured mode and the actual state side by side. See [Filesystem Access](/vaults/filesystem-access).

## Development Settings

Development settings are not production controls:

::docs-table[Development settings]{#dev-keys kind="fields" from="config:"}
| Key | Default | Meaning |
| --- | --- | --- |
| `dev.enabled` | `false` | Development behaviour. |

Do not enable development behavior on production hosts unless a maintainer-specific procedure requires it.

:::related
- [Runtime Paths](/reference/runtime-paths) Where the file, state, sockets and logs live.
- [Platform Comparison](/reference/platforms) What differs between Linux and macOS.
- [Web Console Workflows](/web-console) The console, where some of these settings can also be changed.
:::
