## Storage costs

- **Prices are fetched by default, only for the providers you use.** The server now keeps a current price catalog without being asked: once a day, in the background, it fetches the signed catalog from Valkyrian Labs' hosted price bot (`https://storage-rates-api.vaulthalla.cloud`), and only the prices of the providers (and, for AWS, the regions and storage classes) of its S3 vaults. A server with no S3, R2 or B2 vault makes no request at all; one with only Backblaze B2 vaults asks only for B2's prices. Lookups never wait on the network: no FUSE request, database connection or request thread is held up by a fetch.
- **What a fetch reveals, and how to avoid it.** Each fetch tells the price source your server's IP address and which providers it uses. To make no request at all, set `pricing.storage_rates_api.fetch_enabled: false` (estimates then use only a catalog already cached, and say so when there is none). To keep prices without contacting Valkyrian Labs, run your own price bot and set `base_url` and `signature_public_key_path` to it.
- **Every price is verified, strictly.** Each catalog file must carry a valid Ed25519 signature under a public key built into the server, or, for a self-hosted price bot, the key at `signature_public_key_path`, which then is the only key trusted. There is no warning-only mode, nothing unverified is used (from the network or from the disk cache), and nothing fetched, the source's own `/v1/public-key` included, can add a key. Several keys can be built in, so the next one ships before the hosted bot rotates to it.
- **Expired prices say so.** A catalog is valid for 72 hours from publication. Past that its figures are still shown, marked STALE with the reason, `the price catalog expired at …`, in dry runs, sync events, the API and recovery cost reports. When the hosted bot could not check a provider's prices, its last confirmed ones are used and the estimate says since when: `cloudflare-r2 prices last confirmed 2026-12-07T12:00:00Z: the price bot has failed to check them since …`.
- **`vh vault sync dry-run --refresh-pricing`** now asks for a fetch in the background and prices the dry run from the catalog already cached, instead of fetching while the command waits.

### Breaking: pricing settings replaced

Why: the server consumed prices only when an operator opted in, verified signatures only when a key was configured (warning otherwise), and could send usage to a remote estimator. Prices now come from one signed catalog, verified against built-in keys, and are on by default (#547).

Affected settings under `pricing.storage_rates_api` in `/etc/vaulthalla/config.yaml`:

- New: `fetch_enabled` (default `true`): the one switch that turns fetching off.
- No longer read: `remote_refresh_enabled`, `cache_ttl_seconds`, `refresh_interval_seconds`, `fail_open`, `signature_warning_only`, `prefer_full_catalog`, `use_remote_estimator_for_debug`. The catalog is fetched daily and its expiry decides when it is stale; there is no unverified mode and no remote estimator.
- Unchanged: `base_url`, `timeout_ms`, `signature_public_key_path` (now: the only key trusted for a self-hosted source), `fallback_artifact_base_urls`.

What to do:

- Nothing, to fetch prices: an existing `config.yaml` that says `remote_refresh_enabled: false` (the old shipped default) now fetches, because that key is no longer read.
- To keep the server from contacting any price source, add `fetch_enabled: false` under `pricing.storage_rates_api` and restart, or turn off **Fetch prices** in the console's settings.
- If you pointed `base_url` at your own price bot, set `signature_public_key_path` to its public key: without it, its catalog must verify under the built-in keys.
- Delete the old keys whenever convenient; they are ignored. The settings API still reports them, with fixed values, for clients of protocol version 1.
