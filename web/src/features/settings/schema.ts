// The config.yaml editor's view of core's Config JSON (core/src/config/Config.cpp to_json/from_json). Keys the schema
// doesn't know still render (generically) and round-trip, so a newer daemon's settings are never hidden or dropped.

export type FieldKind =
  | { kind: 'bool' }
  | { kind: 'int'; unit?: string; min?: number; max?: number }
  | { kind: 'port' }
  | { kind: 'text'; mono?: boolean; placeholder?: string; empty?: true } // `empty`: may be left empty, as ""
  | { kind: 'optionalText'; mono?: boolean; placeholder?: string }
  | { kind: 'enum'; options: { value: string; label: string }[] }
  | { kind: 'bytes'; zero?: string } // integer bytes; `zero`: what 0, an empty field, stands for
  | { kind: 'gigabytes' } // a number of GB, 0 too
  | { kind: 'intervalString' } // "24h" / "1d"
  | { kind: 'durationString' } // "30s" / "5m" / "12h" / "90d" / "2w"
  | { kind: 'decimal'; unit?: string }
  | { kind: 'tags'; numeric?: boolean; mono?: boolean }
  | { kind: 'lines'; placeholder?: string }
  | { kind: 'publicAddresses' } // https origins, the first one is the default
  | { kind: 'logLevel' }

export interface FieldDef {
  key: string
  label: string
  hint?: string
  type: FieldKind
  // As core's waitsForRestart (ops/Config.cpp) has it, for the audit trail: tools/contracts/test_settings_restart_contract.py.
  restart?: boolean
  // Shown in place of the hint once the field is changed (a consequence the operator should see before saving).
  changeWarning?: string
  // Rarely changed: behind the section's "Advanced".
  advanced?: true
}

export interface GroupDef {
  key: string
  label: string
  fields: FieldDef[]
}

export interface SectionDef {
  key: string
  label: string
  description: string
  // How a change takes effect, when we know it.
  applies?: string
  restart?: boolean
  warning?: string
  // Managed on another page.
  managedAt?: { href: string; label: string }
  // Edited by a control of its own that saves by itself: not in the settings document.
  panel?: true
  // Keys of the section a dedicated control on this page edits (not shown as generic fields).
  hiddenKeys?: string[]
  // The section of config.yaml its fields are in, when that isn't `key`.
  at?: string
  // Another place people look for here.
  seeAlso?: { href: string; label: string; text: string }
  // More words the search finds the section by: what its own control or page holds, which the search can't see.
  keywords?: string
  fields: FieldDef[]
  groups?: GroupDef[]
}

const int = (unit?: string, min?: number, max?: number): FieldKind => ({ kind: 'int', unit, min, max })
const bool: FieldKind = { kind: 'bool' }
const host: FieldKind = { kind: 'text', mono: true, placeholder: '0.0.0.0' }

export const LOG_LEVELS = ['trace', 'debug', 'info', 'warn', 'error', 'critical', 'off']

const SUBSYSTEMS = [
  'vaulthalla',
  'filesystem',
  'crypto',
  'cloud',
  'auth',
  'websocket',
  'http',
  'shell',
  'db',
  'sync',
  'thumb',
  'storage',
  'types',
  'runtime',
]

export const SECTIONS: SectionDef[] = [
  {
    key: 'websocket_server',
    label: 'Console API',
    description: 'The WebSocket server the web console and its clients talk to.',
    applies: 'The connection cap applies to new connections right away; the rest after the daemon restarts.',
    warning: 'Turning this off or moving it disconnects this console.',
    fields: [
      { key: 'enabled', label: 'Enabled', type: bool, restart: true },
      { key: 'host', label: 'Listen address', type: host, restart: true },
      { key: 'port', label: 'Port', type: { kind: 'port' }, restart: true },
      {
        key: 'max_connections',
        advanced: true,
        label: 'Max connections',
        hint: 'Open console and share sockets; more are refused until one closes.',
        type: int(undefined, 1, 1_000_000),
      },
    ],
  },
  {
    key: 'http_preview_server',
    label: 'Preview & download server',
    description: 'Serves file previews, thumbnails and HTTP downloads.',
    applies: 'The connection cap and the preview size apply right away; the rest after the daemon restarts.',
    fields: [
      { key: 'enabled', label: 'Enabled', type: bool, restart: true },
      { key: 'host', label: 'Listen address', type: host, restart: true },
      { key: 'port', label: 'Port', type: { kind: 'port' }, restart: true },
      {
        key: 'max_connections',
        advanced: true,
        label: 'Max connections',
        hint: 'Each connection (a preview, download or media stream) has its own thread; more get 503.',
        type: int(undefined, 1, 1_000_000),
      },
      { key: 'max_preview_size_bytes', label: 'Largest file to preview', type: { kind: 'bytes' } },
    ],
  },
  {
    key: 's3_gateway',
    label: 'S3 gateway',
    description: 'The S3-compatible endpoint. Keys, buckets and budgets are on the S3 gateway page.',
    applies:
      'Changing Enabled starts or stops the gateway right away; listener settings apply the next time it starts.',
    fields: [
      { key: 'enabled', label: 'Enabled', type: bool },
      { key: 'host', label: 'Listen address', type: host, restart: true },
      { key: 'port', label: 'Port', type: { kind: 'port' }, restart: true },
      { key: 'max_connections', advanced: true, label: 'Max connections', type: int(undefined, 1) },
      { key: 'max_body_size_bytes', advanced: true, label: 'Max request body', type: { kind: 'bytes' } },
      { key: 'require_sigv4', advanced: true, label: 'Require SigV4 signatures', hint: 'Keep on outside development.', type: bool },
      { key: 'allow_path_style', advanced: true, label: 'Path-style requests', type: bool },
      { key: 'allow_virtual_hosted_style', advanced: true, label: 'Virtual-hosted-style requests', type: bool },
      {
        key: 'default_bucket_mode',
        label: 'Default mode for new buckets',
        type: {
          kind: 'enum',
          options: [
            { value: 'local', label: 'Local' },
            { value: 'remote_cache', label: 'Remote cache' },
            { value: 'remote_proxy', label: 'Remote proxy' },
          ],
        },
      },
      { key: 'default_api_exclusive', label: 'New buckets are gateway-only', type: bool },
      {
        key: 'default_upstream_profile',
        label: 'Default upstream profile',
        hint: 'Used by keys set to follow the server default when they create a bucket. Empty: none. Profiles are on the S3 gateway page.',
        type: { kind: 'text', mono: true, placeholder: 'vl-b2', empty: true },
      },
      {
        key: 'reapply_upstream_profile_changes',
        label: 'Buckets follow their profile',
        hint: 'A changed sync strategy or conflict policy of an upstream profile also applies to the buckets created from it, unless a key says otherwise.',
        type: bool,
      },
    ],
    groups: [
      {
        key: 'multipart',
        label: 'Multipart uploads',
        fields: [
          { key: 'min_part_size_bytes', advanced: true, label: 'Minimum part size', type: { kind: 'bytes' } },
          { key: 'abort_after_days', label: 'Abort unfinished uploads after', type: int('days', 1) },
        ],
      },
      {
        key: 'synthetic_local_request_cost_usd',
        label: 'Synthetic local request cost',
        fields: [
          { key: 'list', advanced: true, label: 'LIST', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'head', advanced: true, label: 'HEAD', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'get', advanced: true, label: 'GET', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'put', advanced: true, label: 'PUT', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'delete', advanced: true, label: 'DELETE', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'copy', advanced: true, label: 'COPY', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'downloaded_gb', advanced: true, label: 'Per GB downloaded', type: { kind: 'decimal', unit: 'USD' } },
          { key: 'uploaded_gb', advanced: true, label: 'Per GB uploaded', type: { kind: 'decimal', unit: 'USD' } },
        ],
      },
    ],
  },
  {
    // device_server.remote is the only switch operators change (ws device.remote.enable|disable); it is managed with the
    // listener's live status on the Devices page, so this editor never writes the section (port included).
    key: 'device_server',
    label: 'Device listener',
    description: 'Vaulthalla Desktop’s mutual-TLS endpoint: remote connections, listener status and the server key.',
    managedAt: { href: '/devices/all#remote-connections', label: 'Devices' },
    keywords: 'mac desktop pairing port',
    fields: [],
  },
  {
    key: 'caching',
    label: 'Cache & thumbnails',
    description: 'Local cache size and thumbnail generation.',
    fields: [{ key: 'max_size_bytes', label: 'Cache size limit', type: { kind: 'bytes' } }],
    groups: [
      {
        key: 'thumbnails',
        label: 'Thumbnails',
        fields: [
          {
            key: 'formats',
            label: 'File types',
            hint: 'Extensions that get thumbnails.',
            type: { kind: 'tags', mono: true },
          },
          { key: 'sizes', advanced: true, label: 'Sizes', hint: 'Pixel widths to render.', type: { kind: 'tags', numeric: true } },
          { key: 'expiry_days', advanced: true, label: 'Keep thumbnails for', type: int('days', 1) },
        ],
      },
    ],
  },
  {
    key: 'preview',
    label: 'Previews',
    description: 'How much work this server puts into the picture of a file.',
    applies: 'Applies to the next preview, except where it says that the server has to restart.',
    fields: [
      {
        key: 'max_render_pixels',
        label: 'Largest picture to preview',
        hint: 'Width times height, of an image or a PDF page. A larger one has no preview and can still be downloaded. For a progressive JPEG it is half of this.',
        type: int('pixels', 1_000_000, 1_000_000_000),
      },
    ],
    // `preview.derive.helper_dir` isn't here: the server takes it from config.yaml only.
    groups: [
      {
        key: 'media',
        label: 'Videos, music and large files',
        fields: [
          {
            key: 'transcode',
            label: 'Convert what a browser can’t play',
            hint: 'Needs the package vaulthalla-preview-media on the server.',
            type: {
              kind: 'enum',
              options: [
                { value: 'on_demand', label: 'When somebody asks for it' },
                { value: 'off', label: 'Never' },
              ],
            },
          },
          {
            key: 'hwaccel',
            advanced: true,
            label: 'Convert videos with',
            hint: 'Where the chosen graphics hardware can’t do it, the processor does.',
            type: {
              kind: 'enum',
              options: [
                { value: 'auto', label: 'Whatever works (recommended)' },
                { value: 'software', label: 'The processor only' },
                { value: 'vaapi', label: 'VAAPI' },
                { value: 'qsv', label: 'Intel Quick Sync' },
                { value: 'nvenc', label: 'NVIDIA NVENC' },
              ],
            },
          },
          {
            key: 'remote',
            label: 'Files that are only in the cloud',
            hint: 'How a preview or a download reads a file this server holds no copy of. Parts that are read on their own can’t be checked against the file’s key. Lists of files never fetch anything for their small pictures.',
            restart: true,
            type: {
              kind: 'enum',
              options: [
                { value: 'hydrate', label: 'Fetch the whole file once and keep it' },
                { value: 'ranged', label: 'Fetch only the parts that are read' },
                { value: 'off', label: 'Don’t fetch them: no preview, no download' },
              ],
            },
          },
          {
            key: 'integrity',
            advanced: true,
            label: 'Check that a file is unchanged',
            hint: 'Checking while it is sent starts at once, and cuts the file off if it was tampered with. Checking first makes large files start later.',
            restart: true,
            type: {
              kind: 'enum',
              options: [
                { value: 'optimistic', label: 'While it is sent' },
                { value: 'strict', label: 'Before the first byte is sent' },
              ],
            },
          },
        ],
      },
      {
        key: 'text',
        label: 'Text files',
        fields: [
          {
            key: 'max_edit_bytes',
            label: 'Largest text file to save',
            hint: 'In the text editor, from 1 KB to 268 MB. This console opens text files up to 2.1 MB, whatever is set here.',
            type: { kind: 'bytes' },
          },
        ],
      },
      {
        key: 'derive',
        label: 'Conversions',
        fields: [
          {
            key: 'max_concurrency',
            advanced: true,
            label: 'Conversions at once',
            hint: 'Of videos, camera pictures and 3D models. Each takes processor time and memory of its own.',
            restart: true,
            type: int(undefined, 1, 64),
          },
          {
            key: 'max_queue',
            advanced: true,
            label: 'Conversions that may wait',
            hint: 'When this many wait, the next one is told that the server is busy.',
            type: int(undefined, 1, 100_000),
          },
          {
            key: 'max_ram_bytes',
            advanced: true,
            label: 'Memory for one conversion',
            hint: 'At least 268 MB. One that needs more fails.',
            type: { kind: 'bytes' },
          },
          {
            key: 'max_output_bytes',
            advanced: true,
            label: 'Largest result of a conversion',
            hint: 'For example a converted video or 3D model. At least 1.05 MB.',
            type: { kind: 'bytes' },
          },
          {
            key: 'max_cpu_seconds',
            advanced: true,
            label: 'Processor time for one conversion',
            hint: 'One that uses more is stopped.',
            type: int('seconds', 1, 86_400),
          },
          {
            key: 'wall_timeout_seconds',
            advanced: true,
            label: 'Longest conversion',
            hint: 'One that still runs after this time is stopped.',
            type: int('seconds', 1, 86_400),
          },
          {
            key: 'failure_ttl_hours',
            advanced: true,
            label: 'Try a failed conversion again after',
            hint: 'A file that changed is tried again at once.',
            restart: true,
            type: int('hours', 0, 8760),
          },
        ],
      },
    ],
  },
  {
    key: 'auth',
    label: 'Security',
    description:
      'Sign-in session lifetimes, multi-factor sign-in (MFA), identity checks before protected vaults open, and the passkey (WebAuthn) relying party.',
    fields: [
      { key: 'access_token_expiry_minutes', advanced: true, label: 'Access token lifetime', type: int('minutes', 1) },
      { key: 'refresh_token_expiry_days', label: 'Refresh token lifetime', type: int('days', 1) },
    ],
    groups: [
      {
        // auth.mfa.* (core MfaConfig, #359/#360). Changing the policy is audited; weakening it is mailed to the
        // security recipients. The daemon validates it (and refuses the admin flags without passkeys configured).
        key: 'mfa',
        label: 'Multi-factor sign-in',
        fields: [
          {
            key: 'policy',
            label: 'Who must use a second factor',
            hint: 'Raising it signs affected password-only sessions out at their next request; they set up a factor at their next sign-in.',
            type: {
              kind: 'enum',
              options: [
                { value: 'admins', label: 'Administrators (recommended)' },
                { value: 'all', label: 'Everyone' },
                { value: 'optional', label: 'Nobody (accounts you require stay required)' },
              ],
            },
            changeWarning:
              'Lowering who must use a second factor is recorded in the audit trail and emailed to the security recipients.',
          },
          {
            key: 'admin_webauthn_only',
            label: 'Administrators: passkeys only',
            hint: 'No authenticator apps for accounts that may manage users, roles, settings or keys. Needs passkeys configured below.',
            type: bool,
          },
          {
            key: 'admin_device_bound_only',
            label: 'Administrators: device-bound passkeys only',
            hint: 'Security keys and passkeys that never leave their device, not synced ones (1Password, iCloud Keychain).',
            type: bool,
          },
          {
            key: 'recovery_cooldown_hours',
            label: 'Cooldown after a recovery',
            hint: 'After a recovery-code sign-in or an MFA reset, key export, device approval, account and role changes, secrets and settings wait this long.',
            type: int('hours', 1, 168),
          },
          {
            key: 'step_up_ttl_seconds',
            label: 'Confirmation lasts',
            hint: 'How long confirming a sensitive change (step-up) covers similar changes in that tab.',
            type: int('seconds', 60, 900),
          },
        ],
      },
      {
        // auth.identity_check.* (core IdentityCheckConfig; design/core/identity-gates.md). Off by default. A vault opts in
        // under its own Settings › Identity check; this protects every vault. Turning it off needs an identity check.
        key: 'identity_check',
        label: 'Identity checks before protected vaults open',
        fields: [
          {
            key: 'all_vaults',
            label: 'Require an identity check for every vault',
            hint: 'People confirm it’s them (a passkey, or their password and code) before any vault’s files open; agents can’t open them. One vault at a time: its Settings › Identity check.',
            type: bool,
            changeWarning:
              'The S3 gateway and share links stop reaching vaults that don’t allow them. Turning this off asks you to confirm it’s you.',
          },
          {
            key: 'idle_seconds',
            label: 'Protected vaults lock after',
            hint: 'Idle time after the last use of a protected vault before it asks again. Locking or signing out ends it at once.',
            type: int('seconds', 60, 86400),
          },
        ],
      },
      {
        // auth.webauthn.* (core WebAuthnConfig, #355). The daemon validates it; nothing is read from request headers.
        key: 'webauthn',
        label: 'Passkeys / security keys',
        fields: [
          {
            key: 'rp_id',
            label: 'Relying party ID',
            hint: 'The host name people open this console at, e.g. vault.example.com. Never an IP address. Empty: passkeys are off.',
            type: { kind: 'optionalText', mono: true, placeholder: 'vault.example.com' },
            changeWarning:
              'Passkeys and security keys registered for the current ID stop working once it changes. They are kept, not deleted; people sign in another way and register new ones.',
          },
          { key: 'rp_name', advanced: true, label: 'Name shown by authenticators', type: { kind: 'text', placeholder: 'Vaulthalla' } },
          {
            key: 'origins',
            label: 'Console origins',
            hint: 'One per line, exactly as the browser shows them: https://host or https://host:port (http://localhost:port for development), under the relying party ID.',
            type: { kind: 'lines', placeholder: 'https://vault.example.com' },
          },
        ],
      },
    ],
  },
  {
    key: 'sharing',
    label: 'Sharing',
    description: 'Which links can be made and opened, and how much may go through them.',
    applies:
      'Applies right away, to new links and to links already handed out (they stop opening while their kind is off and work again when it is turned back on).',
    hiddenKeys: ['public_urls'],
    seeAlso: {
      href: '/settings/network#public_addresses',
      label: 'Public addresses',
      text: 'The addresses links start with are set under Network.',
    },
    fields: [
      { key: 'enabled', label: 'Sharing', hint: 'Off: no link can be created or opened. Links are kept.', type: bool },
      { key: 'enable_anonymous', label: 'Anyone-with-the-link shares', type: bool },
      {
        key: 'enable_email_validated',
        label: 'Verified-email shares',
        hint: 'Links whose recipients confirm an invited address.',
        type: bool,
      },
      {
        key: 'enable_max_share_bandwidth',
        label: 'Quota for links of linked servers',
        hint: 'For a server with a traffic allowance. What this server hands out for linked servers (Proxy Mirror) is refused, before it starts, once its links and gifts have used up the amount below. Its own links are counted too, and never refused.',
        type: bool,
      },
      {
        key: 'max_share_bandwidth_volume_bytes',
        label: 'At most',
        hint: 'What visitors get and send. A file passes this server twice, in and out: enter half of an allowance that counts both.',
        type: { kind: 'bytes' },
      },
      {
        key: 'max_share_bandwidth_period',
        label: 'In',
        hint: 'The time before now, not the calendar’s day or month.',
        type: { kind: 'enum', options: [{ value: '1d', label: '24 hours' }, { value: '1w', label: '7 days' }, { value: '1m', label: '30 days' }] },
      },
    ],
  },
  {
    key: 'public_addresses',
    at: 'sharing',
    label: 'Public addresses',
    description: 'Where people outside your network reach this server.',
    applies: 'Applies to new links right away.',
    fields: [
      {
        key: 'public_urls',
        label: 'Public addresses',
        hint: 'Where other people reach this server. Links and gifts start with the first one, unless you pick another. Linked servers can use them too, when this server hands out their links (Proxy Mirror). None: links have the address you are using at the time.',
        type: { kind: 'publicAddresses' },
        changeWarning: 'Links that are already out keep the address they were sent with, also one you take off this list. They stop working if this server can’t be reached there any more.',
      },
    ],
  },
  {
    key: 'vaults',
    label: 'Vaults',
    description:
      'Defaults new vaults start with (existing vaults keep theirs; change those on each vault’s Sync tab), and how long a deleted vault stays restorable. Its encryption key is kept for the key retention window either way.',
    applies: 'Retention windows apply to vaults deleted after the change.',
    fields: [
      { key: 'retention_window', label: 'Restorable for', type: { kind: 'durationString' } },
      {
        key: 'tpm_retention_window',
        label: 'Keep encryption keys for',
        hint: 'Even when a vault is deleted now. Export keys you still need with `vh vault keys export`.',
        type: { kind: 'durationString' },
      },
    ],
    groups: [
      {
        key: 's3',
        label: 'S3/R2 vaults',
        fields: [
          {
            key: 'default_remote_sync_strategy',
            label: 'Sync strategy',
            hint: 'Hybrid: you choose what is stored on disk and what in the cloud, and new files start on disk. A vault without encryption gets Cache instead.',
            type: {
              kind: 'enum',
              options: [
                { value: 'hybrid', label: 'Hybrid' },
                { value: 'cache', label: 'Cache' },
                { value: 'mirror', label: 'Mirror' },
              ],
            },
          },
          {
            key: 'default_remote_conflict_policy',
            label: 'On conflict',
            hint: 'Default for new S3 vaults whose bucket holds the files under their own names. Automatic: where a file changed here and in the bucket, the newer one wins. Ask: that file waits for a decision on the Sync conflicts page or with vh sync resolve, and everything else keeps syncing.',
            type: {
              kind: 'enum',
              options: [
                { value: 'auto', label: 'Automatic' },
                { value: 'keep_local', label: 'Keep local' },
                { value: 'keep_remote', label: 'Keep remote' },
                { value: 'ask', label: 'Ask' },
              ],
            },
          },
          {
            key: 'tpm_retention_window',
            label: 'Keep encryption keys for',
            hint: 'Longer by default: data kept in the bucket stays encrypted with this key.',
            type: { kind: 'durationString' },
          },
        ],
      },
      {
        key: 'smart_versioning',
        label: 'Files changed in their bucket, not through Vaulthalla',
        fields: [
          {
            key: 'limit_gb',
            label: 'Keep the versions from before, up to',
            hint: 'For vaults on Automatic that keep no versions: they stay until somebody decides on the Sync page. The space is never reserved, and is freed as soon as it is needed. A larger change stays for 24 hours. With 0 nothing is kept, and Automatic decides without a safety net.',
            type: { kind: 'gigabytes' },
          },
        ],
      },
    ],
  },
  {
    key: 'sync',
    label: 'Sync',
    description: 'How much of the sync history is kept for troubleshooting, and how much is done at once.',
    fields: [
      { key: 'event_audit_retention_days', label: 'Keep events for', type: int('days', 7) },
      {
        key: 'event_audit_max_entries',
        advanced: true,
        label: 'Keep at most',
        hint: 'Counts sync runs that succeeded, of all vaults. Runs that failed or stalled stay for the days above, for each vault its newest this many.',
        type: int('events', 1000),
      },
      { key: 'worker_threads', advanced: true, label: 'Operations at once', hint: 'Across all vaults. 0: one for each CPU core.', type: int(undefined, 0), restart: true },
      { key: 'max_concurrent_passes', advanced: true, label: 'Syncs at once', hint: 'Others that are due wait their turn.', type: int(undefined, 1), restart: true },
    ],
  },
  {
    key: 'discovery',
    label: 'Service discovery',
    description: 'Linked servers can recommend publishers and relay signed catalogs. Each hop must authorize the publisher.',
    applies: 'Changes apply to the next exchange. Other servers may keep earlier announcements for up to two minutes.',
    fields: [
      {
        key: 'max_hops',
        label: 'Catalog reach',
        hint: 'A direct neighbor is one hop. Set to 0 to stop sending announcements and catalogs.',
        type: int('hops', 0, 16),
      },
      {
        key: 'accept_max_hops',
        advanced: true,
        label: 'Longest accepted route',
        hint: 'Set to 1 for direct neighbors only or 0 to ignore offers and stop relaying. Peers report the distance.',
        type: int('hops', 0, 16),
      },
      {
        key: 'price_max_hops',
        advanced: true,
        label: 'Price catalog fetch distance',
        hint: 'Limited by the longest accepted route. Set to 0 to see recommendations without fetching from peers.',
        type: int('hops', 0, 16),
      },
      {
        key: 'price_autodiscovery',
        label: 'Automatically pair with price publishers',
        hint: 'Exchange device fingerprints through participating links and create API-only pairs. Share a listening address under Linked servers to accept requests. Trusted prices affect estimates and budgets. Existing pairs remain until unlinked.',
        type: bool,
      },
      {
        key: 'price_pair_max_hops',
        advanced: true,
        label: 'Automatic price pairing radius',
        hint: 'Each end checks its own distance. Set to 0 to stop automatic pairing. Full trust always requires approval.',
        type: int('hops', 0, 16),
      },
    ],
  },
  {
    key: 'pricing',
    label: 'Price catalog',
    description: 'Where this server may get storage prices from, for cost estimates and budgets.',
    hiddenKeys: ['source_policy'],
    keywords: 'pricing source hosted linked servers policy cost',
    fields: [
      {
        key: 'enabled',
        advanced: true,
        label: 'Use the price catalog',
        hint: 'Off stops the price catalog entirely: nothing is fetched, cached catalogs are kept but not used, and enforced budgets still refuse what they cannot price.',
        changeWarning: 'Turning this off removes every cost estimate; enforced budgets then refuse budgeted work.',
        type: bool,
      },
    ],
    groups: [
      {
        key: 'storage_rates_api',
        label: 'Remote catalog source',
        fields: [
          {
            key: 'base_url',
            label: 'Catalog URL',
            hint: 'One signed file, the same for every server: {URL}/v1/catalog.bundle.json. Contacted only when the pricing source allows it.',
            type: { kind: 'text', mono: true },
          },
          { key: 'timeout_ms', advanced: true, label: 'Request timeout', type: int('ms', 100) },
          {
            key: 'signature_public_key_path',
            advanced: true,
            label: 'Independent publisher key',
            hint: 'The public key of a price publisher you run. Not set: only the hosted catalog’s built-in keys are trusted.',
            type: { kind: 'optionalText', mono: true, placeholder: 'Not set' },
          },
          {
            key: 'fallback_artifact_base_urls',
            advanced: true,
            label: 'Mirror URLs',
            hint: 'One URL per line. Mirrors serve the same signed catalog.',
            type: { kind: 'lines', placeholder: 'https://…' },
          },
        ],
      },
    ],
  },
  {
    key: 'stats_snapshots',
    label: 'Health history',
    description: 'Snapshots behind the health trends.',
    fields: [
      { key: 'enabled', label: 'Record snapshots', type: bool },
      { key: 'runtime_interval_seconds', advanced: true, label: 'Runtime snapshot every', type: int('seconds', 1) },
      { key: 'gauge_observation_interval_seconds', advanced: true, label: 'Sample gauges every', type: int('seconds', 1, 60) },
      { key: 'vault_interval_seconds', advanced: true, label: 'Vault snapshot every', type: int('seconds', 300) },
      { key: 'retention_days', label: 'Keep snapshots for', type: int('days', 1) },
      { key: 'rollup_5m_retention_days', advanced: true, label: 'Keep 5-minute trends for', type: int('days', 1) },
      { key: 'rollup_1h_retention_days', advanced: true, label: 'Keep hourly trends for', type: int('days', 1) },
    ],
  },
  {
    key: 'fixes',
    label: 'Fixes',
    description: 'What this server does about causes of failed syncs it knows. Each is tried once, and shown with the finding.',
    fields: [{ key: 'automatic', label: 'Fix by itself', type: bool, hint: 'Off: nothing is done by itself, and the same fixes are offered instead.' }],
    groups: [
      {
        key: 'rules',
        label: 'Done by itself, or offered',
        fields: [
          { key: 'outage_cleared', label: 'Sync again once an outage is over', type: bool, hint: 'Asks the provider whether it answers again, instead of waiting for the next sync.' },
          { key: 'sign_in_again', label: 'Sign in to AWS again', type: bool, hint: 'With this server’s certificate, when AWS refused the sign-in it has.' },
          { key: 'plan_again', label: 'Sync again after another server wrote', type: bool, hint: 'Reads the bucket’s state again first.' },
          { key: 'use_region', label: 'Offer the right region', type: bool, hint: 'When AWS names the region a bucket is in. Never changed by itself.' },
          { key: 'restart_sync', label: 'Offer to restart a sync that stands still', type: bool, hint: 'After an hour without progress. Never done by itself.' },
        ],
      },
    ],
  },
  {
    key: 'services',
    label: 'Background services',
    description: 'Database cleanup and connection housekeeping.',
    applies: 'Idle sign-out changes right away, also for people already signed in; the rest after the daemon restarts.',
    fields: [],
    groups: [
      {
        key: 'db_sweeper',
        label: 'Database sweeper',
        fields: [{ key: 'sweep_interval_minutes', advanced: true, label: 'Sweep every', type: int('minutes', 5), restart: true }],
      },
      {
        key: 'connection_lifecycle_manager',
        label: 'Connections',
        fields: [
          {
            key: 'idle_timeout_minutes',
            label: 'Sign out idle web users after',
            type: int('minutes', 0),
            hint: 'Counts keyboard, pointer and scroll input only, not background activity. 0 turns it off. Vaulthalla Desktop is exempt.',
          },
          {
            key: 'unauthenticated_timeout_seconds',
            advanced: true,
            label: 'Close unauthenticated connections after',
            type: int('seconds', 30),
            restart: true,
          },
          { key: 'sweep_interval_seconds', advanced: true, label: 'Check every', type: int('seconds', 15), restart: true },
        ],
      },
    ],
  },
  {
    key: 'trash',
    label: 'Trash',
    description: 'How long deleted and replaced files can be brought back, and how much of the disk they may take.',
    panel: true,
    keywords: 'keep files for size limit free disk space empty restore deleted retention',
    fields: [],
  },
  {
    key: 'auditing',
    label: 'Audit & retention',
    description: 'Audit log rotation and how long records are kept.',
    applies: 'Audit log settings apply after the daemon restarts.',
    fields: [],
    groups: [
      {
        key: 'audit_log',
        label: 'Audit log',
        fields: [
          { key: 'retention_days', label: 'Keep logs for', type: int('days', 1), restart: true },
          { key: 'rotate_max_size_bytes', advanced: true, label: 'Rotate at', type: { kind: 'bytes' }, restart: true },
          { key: 'rotate_interval', advanced: true, label: 'Rotate every', type: { kind: 'intervalString' }, restart: true },
          {
            key: 'compression',
            advanced: true,
            label: 'Compression',
            type: {
              kind: 'enum',
              options: [
                { value: 'zstd', label: 'zstd' },
                { value: 'gzip', label: 'gzip' },
                { value: 'none', label: 'None' },
              ],
            },
            restart: true,
          },
          { key: 'max_retained_logs_size_bytes', label: 'Total size limit', type: { kind: 'bytes' }, restart: true },
          {
            key: 'strict_retention',
            label: 'Always keep the full retention period',
            hint: 'Even past the size limit.',
            type: bool,
            restart: true,
          },
        ],
      },
      {
        key: 'encryption_waivers',
        label: 'Encryption waivers',
        fields: [{ key: 'retention_days', label: 'Keep for', type: int('days', 1) }],
      },
      {
        key: 'files_trashed',
        label: 'Records of deleted files',
        fields: [
          {
            key: 'retention_days',
            label: 'Keep for',
            type: int('days', 1),
            hint: 'Of files that have left the trash. How long a file stays in the trash is set under Trash.',
          },
        ],
      },
    ],
  },
  {
    key: 'logging',
    label: 'Logging',
    description: 'Log verbosity for the console output, the log file and each subsystem.',
    restart: true,
    applies: 'Applies after the daemon restarts.',
    fields: [],
    groups: [
      {
        key: 'levels',
        label: 'Levels',
        fields: [
          { key: 'console_log_level', label: 'Console', type: { kind: 'logLevel' } },
          { key: 'file_log_level', label: 'Log file', type: { kind: 'logLevel' } },
        ],
      },
      {
        key: 'levels.subsystem_levels',
        label: 'Subsystems',
        fields: SUBSYSTEMS.map(key => ({ key, advanced: true, label: key, type: { kind: 'logLevel' } })),
      },
    ],
  },
  {
    key: 'database',
    label: 'Database',
    description:
      'PostgreSQL connection. The password is sealed and managed with `vh setup db` / `vh secret`, not here.',
    restart: true,
    applies: 'Applies after the daemon restarts.',
    warning: 'A wrong value here stops the daemon from starting. Prefer `vh setup db` or `vh setup remote-db`.',
    fields: [
      { key: 'host', label: 'Host', type: { kind: 'text', mono: true } },
      { key: 'port', label: 'Port', type: { kind: 'port' } },
      { key: 'name', label: 'Database', type: { kind: 'text', mono: true } },
      { key: 'user', label: 'User', type: { kind: 'text', mono: true } },
      { key: 'pool_size', advanced: true, label: 'Connection pool size', type: int(undefined, 1) },
    ],
  },
  {
    key: 'email',
    label: 'Email delivery',
    description: 'Provider, sender and secrets for operator email.',
    managedAt: { href: '/notifications', label: 'Notifications' },
    keywords: 'smtp mail server from address password',
    fields: [],
  },
  {
    key: 'operator_emails',
    label: 'Operator emails',
    description: 'Recipients, alerts, weekly recap and security notices.',
    managedAt: { href: '/notifications', label: 'Notifications' },
    keywords: 'mail notify report',
    fields: [],
  },
  {
    key: 'transfer',
    label: 'Uploads',
    description: 'How large files are sent in parts, and how long an upload that stopped can go on.',
    applies: 'Applies to new uploads; the number of files finished at once after the daemon restarts.',
    fields: [
      { key: 'max_file_bytes', label: 'Largest file', hint: 'Of any upload: in this console, Vaulthalla Desktop, vh and AI apps. Empty: 5 TB.', type: { kind: 'bytes', zero: '5 TB' } },
      { key: 'session_idle_ttl_hours', label: 'Keep an unfinished upload for', hint: 'After its last part.', type: int('hours', 1) },
      { key: 'session_max_age_hours', label: 'But no longer than', hint: 'After it began.', type: int('hours', 1) },
      { key: 'max_session_files', advanced: true, label: 'Files in one upload', type: int('files', 1, 65_536) },
      { key: 'max_parts_in_flight', advanced: true, label: 'Parts at once', hint: 'Of one upload.', type: int(undefined, 1, 16) },
      { key: 'part_default_bytes', advanced: true, label: 'Suggested part size', type: { kind: 'bytes' } },
      { key: 'part_min_bytes', advanced: true, label: 'Smallest part', type: { kind: 'bytes' } },
      { key: 'max_part_bytes', advanced: true, label: 'Largest part', type: { kind: 'bytes' } },
      { key: 'commit_workers', advanced: true, label: 'Files finished at once', hint: 'Encrypted and put in their place.', type: int(undefined, 1, 8), restart: true },
    ],
  },
  {
    key: 'dev',
    label: 'Development',
    description: 'Maintainer-only behaviour.',
    warning: 'Don’t enable development behaviour on a production host.',
    fields: [
      { key: 'enabled', label: 'Development mode', type: bool },
    ],
  },
]

// Where a section's fields are in the settings document.
export const rootOf = (section: SectionDef) => section.at ?? section.key

// Whether a changed setting (its full path, e.g. services.db_sweeper.sweep_interval_minutes) waits for a restart.
export const needsRestart = (path: string) =>
  SECTIONS.some(section => {
    const root = rootOf(section)
    return (
      path.startsWith(`${root}.`)
      && (section.restart
        || section.fields.some(f => f.restart && path === `${root}.${f.key}`)
        || section.groups?.some(g => g.fields.some(f => f.restart && path === `${root}.${g.key}.${f.key}`)))
    )
  })
