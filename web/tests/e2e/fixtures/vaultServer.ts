import { type Page } from '@playwright/test'
import { start, vault } from '../helpers/healthServer'
import { NOW, type ScriptedRole } from '../helpers/scriptedWs'

// One vault's page, scripted: everything stats.vault.* answers about a vault with a bucket, its trends with the range behind each
// value and a gap, and the delays that let the answers come one after another.

type Obj = Record<string, unknown>
const HOUR = 3600
const PHOTO = '/Family/2026/Holidays in the mountains/IMG_20260714_183211.jpg'

export const PHOTOS = {
  ...vault(4, 'Photos'), owner: 'e2e-user', description: 'Family photos', storage_layout: 'opaque_v1', encrypt_upstream: true,
  sync: { enabled: true, interval: 900, strategy: 'cache', conflict_policy: 'keep_local', s3_request_budget: {}, max_remote_index_age_seconds: null },
  remotes: [{ id: 1, name: 'b2', api_key_id: 3, bucket: 'family-photos-b2', storage_tier: null, state: 'active', provider: 'Backblaze B2', access: { mode: 'full', reason: null }, last_pass: null, fill: null, last_error: null }],
}
export const LOCAL = { ...vault(6, 'Documents'), type: 'local', owner: 'e2e-user' }

const wave = (hours: number, base: number, swing: number, seed: number, whole = false) => {
  const step = hours <= 168 ? 300 : 3600
  const n = Math.round((hours * 3600) / step)
  const as = (v: number) => (whole ? Math.round(v) : v)
  return Array.from({ length: n }, (_, i) => {
    const at = NOW - (n - 1 - i) * step
    const k = Math.round(at / 300) % 100_000
    const v = Math.max(0, base + swing * (Math.sin((k + seed * 31) / 21) * 0.6 + Math.sin((k * 1.7 + seed * 13) / 7) * 0.25 + Math.sin(k * seed) * 0.12))
    return { created_at: at, value: as(v), min: as(v * 0.9), avg: as(v), max: as(v * 1.12) }
  }).filter(p => p.created_at < NOW - 11.5 * HOUR || p.created_at > NOW - 9.5 * HOUR) // the server was off for two hours
}
const trends = (hours: number) => ({
  scope: 'vault', vault_id: 4, window_hours: hours, checked_at: NOW,
  series: [
    ['capacity_logical_size', 'Logical size', 'bytes', 'vault.capacity', wave(hours, 2.1e11, 8e9, 3)],
    ['storage_vault_size_bytes', 'Vault size', 'bytes', 'vault.storage', wave(hours, 1.1e11, 4e9, 5)],
    ['activity_mutations_24h', 'Mutations 24h', 'count', 'vault.activity', wave(hours, 120, 90, 7, true)],
    ['sync_bytes_24h', 'Sync bytes 24h', 'bytes', 'vault.sync', wave(hours, 2.4e9, 2e9, 9)],
    ['sync_errors_24h', 'Sync errors 24h', 'count', 'vault.sync', wave(hours, 0.3, 1.2, 11, true)],
    ['retention_trash_bytes', 'Trash bytes', 'bytes', 'vault.retention', wave(hours, 1.2e10, 3e9, 13)],
  ].map(([key, label, unit, snapshot_type, points]) => ({ key, label, unit, snapshot_type, points })),
})

// What each command says while all is well.
export const WELL: Record<string, Obj | null> = {
  'stats.vault': { capacity: { capacity: 0, logical_size: 2.1e11, physical_size: 1.1e11, cache_size: 4.2e9, free_space: 5.1e11, file_count: 48_211, directory_count: 1204, average_file_size: 4.35e6, largest_file_size: 1.2e10, top_file_extensions: { mov: 1.2e11, heic: 5.4e10, jpg: 2.6e10, psd: 6e9, xmp: 2e9, pdf: 8e8, txt: 1e6 } } },
  'stats.vault.sync': {
    vault_id: 4, overall_status: 'healthy', current_state: 'idle', sync_enabled: true, sync_interval_seconds: 900, last_sync_at: NOW - 240, last_success_at: NOW - 240, latest_event: { status: 'success' }, error_count_24h: 0, error_count_7d: 2, failed_ops_24h: 0,
    retry_count_24h: 0, conflict_count_open: 0, bytes_up_24h: 2.1e9, bytes_down_24h: 3e8, bytes_total_24h: 2.4e9, stalled_run_count: 0, s3_budget_unlimited_legacy: false, s3_budget_warning: null, checked_at: NOW,
  },
  'stats.vault.recovery': { vault_id: 4, backup_policy_present: false, backup_enabled: false, backup_status: 'unknown', recovery_readiness: 'unknown', backup_interval_seconds: 0, last_backup_at: null, last_error: null, checked_at: NOW },
  'stats.vault.security': {
    vault_id: 4, overall_status: 'healthy', encryption_status: 'encrypted', current_key_version: 3, key_age_days: 41, file_count: 48_211, files_current_key_version: 48_211, files_legacy_key_version: 0, files_unknown_key_version: 0, unauthorized_access_attempts_24h: 0,
    rate_limited_attempts_24h: 0, last_denied_access_at: null, last_denied_access_reason: null, integrity_check_status: 'not_available', last_integrity_check_at: null, checked_at: NOW,
  },
  'stats.vault.activity': {
    vault_id: 4, uploads_24h: 84, uploads_7d: 611, deletes_24h: 3, deletes_7d: 40, moves_24h: 0, moves_7d: 12, renames_24h: 6, renames_7d: 31, copies_24h: 0, copies_7d: 2, restores_24h: 0, restores_7d: 1, bytes_added_24h: 2.1e9, bytes_removed_24h: 4e7,
    last_activity_at: NOW - 900, last_activity_action: 'upload', checked_at: NOW,
    recent_activity: [
      { source: 'fs', action: 'upload', path: PHOTO, user_id: 7, user_name: 'e2e-user', status: 'success', error: null, bytes: 8e6, occurred_at: NOW - 900 },
      { source: 'fs', action: 'rename', path: '/Family/2026/Cover.psd', user_id: 9, user_name: 'hannah', status: 'success', error: null, bytes: 0, occurred_at: NOW - 7200 },
    ],
    top_active_users: [{ user_id: 9, user_name: 'hannah', count: 71 }, { user_id: 7, user_name: 'e2e-user', count: 22 }], top_touched_paths: [],
  },
  'stats.vault.operations': {
    vault_id: 4, scope: 'vault', overall_status: 'healthy', stale_threshold_seconds: 900, pending_operations: 0, in_progress_operations: 1, stalled_operations: 0, failed_operations_24h: 0, cancelled_operations_24h: 1, active_share_uploads: 0, stalled_share_uploads: 0,
    failed_share_uploads_24h: 0, oldest_pending_operation_age_seconds: null, upload_bytes_expected_active: 0, upload_bytes_received_active: 0, recent_operation_errors: [], checked_at: NOW,
  },
  'stats.vault.shares': {
    vault_id: 4, active_links: 5, public_links: 2, email_validated_links: 3, links_created_24h: 1, downloads_24h: 17, uploads_24h: 2, denied_attempts_24h: 0, failed_attempts_24h: 0, rate_limited_attempts_24h: 0, checked_at: NOW,
    top_links_by_access: [{ share_id: 's1', label: 'Wedding pictures', root_path: '/Family/Wedding', access_count: 212, download_count: 40 }],
  },
  'stats.vault.storage': {
    vaults: [{ vault_id: 4, vault_name: 'Photos', type: 's3', active: true, backend_status: 'healthy', vault_size_bytes: 1.1e11, quota_bytes: 0, free_space_bytes: 5.1e11, cache_size_bytes: 4.2e9, min_free_space_ok: true, provider_latency_avg_ms: 84, provider_latency_max_ms: 912, provider_errors_total: 2, provider_ops_total: 18_211, last_provider_error: null, last_provider_success_at: NOW - 240, bucket: 'family-photos-b2' }],
  },
  'stats.vault.retention': {
    vault_id: 4, scope: 'vault', cleanup_status: 'healthy', trash_keep_seconds: 30 * 24 * HOUR, trashed_files_count: 210, trashed_bytes_total: 1.2e10, trashed_files_past_retention_count: 0, cache_entries_total: 5210, cache_entries_expired: 0, cache_bytes_total: 2.6e9,
    cache_max_size_bytes: 1e10, sync_events_total: 812, sync_events_past_retention_count: 0, sync_event_retention_days: 30, audit_log_entries_total: 2881, audit_log_entries_past_retention_count: 0, audit_log_retention_days: 365, checked_at: NOW,
  },
  'stats.vault.pricing': { active_policies: 1, blocked_syncs_24h: 0, warning_notifications: 0, critical_notifications: 0, unacknowledged_notifications: 0, pending_overrides: 0, current_monthly_spend: '1.84000000', projected_monthly_spend: '2.31000000', currency: 'USD', trends: [], active_notifications: [], recent_overrides: [] },
}

// The finding that names it, as the server raises it for two vaults at once, and what the vault's own readings say then.
const subject = (id: number, name: string, detail: string) => ({ kind: 'vault', id: String(id), name, reason: 'sync_failed', detail, at: NOW - 600, record_id: null })
export const SYNC_FAILING = {
  class: 'system.storage.sync_failing', subject: '', card_id: 'system.storage', severity: 'error', title: 'Storage', class_title: 'A vault keeps failing to sync', message: '2 vaults fail to sync.', href: '/vaults', metric_key: null, notifies: true, state: 'active', mark: null,
  remedies: [{ id: 'open', label: 'Open the vault', kind: 'open', href: '/vaults/4', command: null, payload: null, effect: null }], opened_at: NOW - 4 * HOUR, evidence: [],
  subjects: [subject(4, 'Photos', '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>'), subject(5, 'Family tapes', 'The bucket is gone')],
  explanation: { meaning: 'Files of these vaults stay on this server and don’t reach their bucket.', causes: ['The credential may not write there any more.'], try: ['Check the credential of the bucket.'] },
}
export const FAILING: typeof WELL = {
  ...WELL,
  'stats.vault.sync': { ...WELL['stats.vault.sync'], overall_status: 'error', current_state: 'error', last_success_at: NOW - 26 * HOUR, latest_event: { status: 'error' }, last_error_message: 'S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>', error_count_24h: 96, error_count_7d: 98, failed_ops_24h: 12, bytes_up_24h: 0, bytes_down_24h: 0 },
  'stats.vault.operations': {
    ...WELL['stats.vault.operations'], overall_status: 'warning', failed_operations_24h: 2,
    recent_operation_errors: [{ source: 'operation', id: '412', operation: 'move', status: 'error', target: '/Family/2025', path: PHOTO, error: 'The destination already has a file with this name', occurred_at: NOW - 7000 }],
  },
}

// What the vault's own record says of it (storage.vault.get), with the reason for those who may read it.
export const TROUBLE = { state: 'failing', since: NOW - 4 * HOUR, reason: 'S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>' }

// Every reading comes at its own time.
export const SLOW = {
  'health.findings.list': 260, 'stats.vault.storage': 340, 'stats.vault': 180, 'stats.vault.sync': 420, 'stats.vault.recovery': 90, 'stats.vault.security': 520, 'stats.vault.activity': 300, 'stats.vault.shares': 480, 'stats.vault.operations': 150, 'stats.vault.retention': 620,
  'stats.vault.pricing': 560, 'stats.vault.trends': 700, 'stats.vault.sync.runs': 450, 'trash.list': 380, 'auth.users.list': 400, 'storage.apiKey.list': 330, 'vault.recovery.status': 440, 'pricing.budget.policy.list': 370, 'vault.remote.list': 350,
}

export const RECOVERY = {
  vault_id: 4, mode: 'local_snapshots', snapshot_quota_bytes: null, cost_alert_monthly: null, local_versioning: { enabled: true, keep_last: 10, max_age_days: null, quota_bytes: null }, provider: {}, snapshots: { count: 6, stored_bytes: 3.1e9 }, versions: { count: 410, stored_bytes: 9e8 },
  backlog: { pending: 0, failing: 0 }, retained_key_versions: [], warnings: [],
}

// `stats`: what stats.vault.* says; a command that is null there is refused, as for a role that may not read it. `record`: what the
// vault's own record says otherwise.
export const openVault = (page: Page, { stats = WELL, trouble = stats === FAILING ? TROUBLE : undefined, recovery = RECOVERY, record = {}, role = 'all', path = '/vaults/4', ...over }: { stats?: typeof WELL; trouble?: Obj; recovery?: Obj | null; record?: Obj; role?: ScriptedRole; path?: string } & NonNullable<Parameters<typeof start>[2]> = {}) => {
  const said: Record<string, (p: Obj) => unknown> = {
    'storage.vault.get': p => ({ vault: p.id === 6 ? LOCAL : { ...PHOTOS, ...record, sync_state: trouble ?? { state: 'ok', since: null, reason: null } } }),
    'stats.vault.trends': p => ({ stats: trends(Number(p.window_hours)) }),
    'stats.vault.sync.runs': () => ({ stats: { vault_id: 4, runs: [] } }),
    'vault.recovery.status': () => ({ status: recovery }),
    'trash.list': () => ({ trash: { keep: { seconds: 30 * 24 * HOUR, limit_bytes: null, managed_by: null }, files: 210, bytes: 1.2e10, here_bytes: 1.2e10, bucket_bytes: 9e9, undecided_bytes: 0, items: [] } }),
    'auth.users.list': () => ({ users: [] }),
    'storage.apiKey.list': () => ({ keys: [] }),
    'pricing.budget.policy.list': () => ({ policies: [] }),
  }
  const answer = (command: string, p: Obj) => {
    if (over.also && command in over.also) return undefined
    if (command in stats) return stats[command] === null ? { error: 'You may not read this', code: 'denied' } : { data: { stats: stats[command] } }
    if (command === 'vault.recovery.status' && !recovery) return { error: 'You may not read this', code: 'denied' }
    return command in said ? { data: said[command](p) } : undefined
  }
  // `also` names what this server answers besides its own commands.
  const also = { ...Object.fromEntries(Object.keys(said).map(c => [c, null])), ...over.also }
  return start(page, role, { vaults: [PHOTOS, vault(5, 'Family tapes'), LOCAL], ...over, answer, also }, path)
}
