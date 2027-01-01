import { NOW } from './scriptedWs'

// What a busy server answers to the stats.* reads behind the Health detail pages, in the shapes of core/src/stats/model.
type Obj = Record<string, unknown>

const HOUR = 3600
const SERVICES = [
  'HttpService', 'WebSocketService', 'FuseService', 'SyncController', 'SnapshotService', 'HealthNotifier', 'FsChangeNotifier', 'LogRotationService',
  'ThumbnailService', 'TrashService', 'AuditService', 'ShareService', 'NotificationService', 'PriceCatalogService', 'S3GatewayService', 'CertificateService',
  'BackupService', 'PeerService', 'MirrorService', 'OpaqueCopyPublisher', 'RetentionService', 'SessionSweeper', 'KeyRotationService', 'CloudLinkService',
  'DeviceService', 'RelayService', 'LocalSpaceService', 'RecoveryService', 'ManifestService', 'UploadSweeper', 'WebhookService', 'EmailService',
  'DiscoveryService', 'AwsSessionService', 'CommandService', 'PreviewService', 'StatsService',
]

const pool = (name: string, workers: number, busy: number, queue: number, status = 'normal') => ({
  name, worker_count: workers, busy_worker_count: busy, idle_worker_count: workers - busy, has_idle_worker: workers > busy, queue_depth: queue, pressure_ratio: queue / workers, stopped: false, status,
})

const op = (name: string, count: number, errors = 0, alertable = 0, avg = 0.3, max = 12, read = 0, written = 0) => ({
  op: name, count, successes: count - errors, errors, expected_errors: errors - alertable, alertable_errors: alertable, bytes_read: read, bytes_written: written, total_us: count * avg * 1000,
  max_us: max * 1000, avg_ms: avg, max_ms: max, error_rate: count ? errors / count : 0, expected_error_rate: 0, alertable_error_rate: count ? alertable / count : 0,
})

const vault = (id: number, name: string, type: string, size: number, over: Obj = {}) => ({
  vault_id: id, vault_name: name, type, active: true, allow_fs_write: true, quota_bytes: 0, free_space_bytes: 5.08e11, cache_size_bytes: 1e9, vault_size_bytes: size, backend_status: 'healthy',
  min_free_space_ok: true, upstream_encryption_enabled: type === 's3' ? true : null, bucket: type === 's3' ? `valkyrian-${name.toLowerCase().replace(/\s/g, '-')}` : null, last_provider_error: null, ...over,
})

const cache = (hits: number, misses: number, used: number, capacity: number | null) => ({
  hits, misses, evictions: 214, inserts: misses, invalidations: 1021, bytes_read: hits * 90_000, bytes_written: misses * 90_000, used_bytes: used, free_bytes: capacity === null ? null : capacity - used,
  capacity_bytes: capacity, hit_rate: hits + misses ? hits / (hits + misses) : 0, op: { count: misses, total_us: misses * 4100, max_us: 311_000, avg_ms: 4.1, max_ms: 311 },
})

export const DETAILS: Record<string, Obj> = {
  'stats.system.health': {
    overall_status: 'healthy',
    runtime: { all_running: true, service_count: SERVICES.length, services: SERVICES.map(name => ({ entry_name: name, service_name: name, running: true, interrupted: false })) },
    protocols: { running: true, io_context_initialized: true, websocket_configured: true, websocket_ready: true, http_preview_configured: true, http_preview_ready: true },
    s3_gateway: { running: true, configured: true, ready: true, host: '127.0.0.1', port: 36972, active_sessions: 2, total_requests: 18_442, failed_requests: 3 },
    deps: {
      storage_manager: true, api_key_manager: true, auth_manager: true, session_manager: true, secrets_manager: true, sync_controller: true, fs_cache: true, shell_usage_manager: true, http_cache_stats: true,
      fuse_session: true, fuse_mount: 'fuse', mount_state: 'mounted', mount_backend: 'fuse', mount_isolation: 'process', mount_detail: null, secrets_backend: 'tpm2', secrets_posture: 'hardware', secrets_policy: 'none',
      secrets_pcr_bound: 0, secrets_warning: null,
    },
    shell: { admin_uid_bound: true },
    database: { pool_size: 16, idle: 13, in_use: 3, broken_idle: 0, reconnects: 1, reconnect_failures: 0, consecutive_reconnect_failures: 0, acquire_timeouts: 0, reachable: true, probe_latency_ms: 0.8, probe_error: null },
    summary: { services_ready: 37, services_total: 37, deps_ready: 10, deps_total: 10, protocols_ready: 4, protocols_total: 4, checked_at: NOW },
    uptime_seconds: 12 * 24 * HOUR + 4 * HOUR,
  },
  'stats.system.threadpools': {
    overall_status: 'healthy', total_worker_count: 54, total_queue_depth: 3, total_idle_worker_count: 47, max_pressure_ratio: 0.25, pressured_pool_count: 0, saturated_pool_count: 0, checked_at: NOW,
    pools: [pool('fuse', 16, 3, 0, 'idle'), pool('http', 12, 2, 0, 'idle'), pool('sync', 8, 1, 2), pool('thumbnails', 4, 1, 1), pool('stats', 2, 0, 0, 'idle'), pool('websocket', 12, 0, 0, 'idle')],
  },
  'stats.system.connections': {
    status: 'healthy', active_ws_sessions_total: 6, active_human_sessions: 3, active_share_sessions: 1, active_share_pending_sessions: 0, active_unauthenticated_sessions: 0, oldest_session_age_seconds: 41_200,
    oldest_unauthenticated_session_age_seconds: null, idle_timeout_minutes: 60, unauthenticated_timeout_seconds: 30, sweep_interval_seconds: 15, sessions_swept_24h: null, connections_opened_24h: null,
    connections_closed_24h: null, connection_errors_24h: null, sessions_by_mode: { human: 3, share: 1, device: 2 }, top_user_agents: [], top_user_agents_available: false, top_remote_ips_limited: [], top_remote_ips_available: false, checked_at: NOW,
  },
  'stats.system.fuse': {
    total_ops: 184_201, total_successes: 181_880, total_errors: 2321, expected_errors: 2309, alertable_errors: 12, error_rate: 0.0126, expected_error_rate: 0.0125, alertable_error_rate: 0.00007, ops_60m: 9120, alertable_errors_60m: 0,
    alertable_error_rate_60m: 0, read_bytes: 8.1e10, write_bytes: 2.2e10, open_handles_current: 14, open_handles_peak: 212, checked_at: NOW, alertable_errno_types: 1,
    ops: [
      op('getattr', 91_200, 2100, 0, 0.1, 9), op('lookup', 40_100, 209, 0, 0.2, 14), op('read', 31_000, 8, 8, 0.9, 412, 8.1e10), op('write', 12_400, 4, 4, 1.4, 512, 0, 2.2e10), op('readdir', 6100, 0, 0, 0.6, 31), op('open', 1900),
      op('release', 1480), op('mkdir', 21), op('unlink', 0), op('rename', 0), op('setxattr', 0), op('fsync', 0),
    ],
    top_errors: [{ errno_value: 2, name: 'ENOENT', count: 2309, alertable_count: 0 }, { errno_value: 5, name: 'EIO', count: 12, alertable_count: 12 }],
  },
  'stats.fs.cache': cache(88_310, 2712, 2.6e9, null),
  'stats.http.cache': cache(4120, 980, 6.4e8, 2e9),
  'stats.system.storage': {
    overall_status: 'healthy', vault_count_total: 13, local_vault_count: 4, s3_vault_count: 9, active_vault_count: 12, inactive_vault_count: 1, degraded_vault_count: 0, error_vault_count: 0, opaque_vault_count: 2, opaque_storage_bytes: 4.4e10, checked_at: NOW,
    vaults: [
      vault(1, 'Default Vault', 'local', 0), vault(4, 'Photos', 's3', 2.1e11), vault(5, 'Family tapes', 's3', 1.1e12, { quota_bytes: 2e12 }), vault(6, 'Documents', 's3', 8.2e9), vault(7, 'Scratch', 'local', 4.1e9, { active: false, backend_status: 'inactive' }),
      ...['Music', 'Projects', 'Archive 2024', 'Archive 2025', 'Contracts', 'Design', 'Receipts', 'Backups'].map((name, i) => vault(8 + i, name, i % 4 ? 's3' : 'local', (i + 1) * 3.3e9)),
    ],
  },
  'stats.system.db': {
    connected: true, status: 'healthy', error: null, database_name: 'vaulthalla', db_size_bytes: 8.2e8, connections_active: 2, connections_idle: 8, connections_idle_in_transaction: 0, connections_total: 10, connections_max: 100,
    cache_hit_ratio: 0.553, pg_stat_statements_enabled: false, slow_query_count: null, deadlocks: 0, temp_bytes: 0, deadlocks_24h: 0, temp_bytes_24h: 1.2e7, oldest_transaction_age_seconds: 0.4, checked_at: NOW,
    largest_tables: [['fs_entry', 3.1e8, 1_204_331], ['stats_metric_rollup', 1.9e8, 902_110], ['file_versions', 9e7, 410_220], ['audit_log', 5.2e7, 288_100], ['sync_event', 3e7, 91_000]].map(([t, b, r]) => ({ table_name: `public.${t}`, total_bytes: b, row_estimate: r })),
  },
  'stats.system.retention': {
    vault_id: null, scope: 'system', cleanup_status: 'healthy', trash_retention_days: 30, trash_keep_seconds: 30 * 24 * HOUR, sync_event_retention_days: 30, sync_event_max_entries: 10_000, audit_log_retention_days: 365, cache_expiry_days: 30,
    cache_max_size_bytes: 1e10, trashed_files_count: 412, trashed_bytes_total: 4.1e10, oldest_trashed_age_seconds: 21 * 24 * HOUR, trashed_files_past_retention_count: 0, trashed_bytes_past_retention: 0, sync_events_total: 8121, sync_events_past_retention_count: 0,
    audit_log_entries_total: 288_100, oldest_audit_log_age_seconds: 200 * 24 * HOUR, audit_log_entries_past_retention_count: 0, share_access_events_total: 611, oldest_share_access_event_age_seconds: 90 * 24 * HOUR, cache_entries_total: 5210,
    cache_bytes_total: 2.6e9, cache_eviction_candidates: 0, cache_entries_expired: 0, checked_at: NOW,
  },
  'stats.system.operations': {
    vault_id: null, scope: 'system', overall_status: 'healthy', stale_threshold_seconds: 900, pending_operations: 0, in_progress_operations: 2, failed_operations_24h: 0, cancelled_operations_24h: 1, stalled_operations: 0,
    oldest_pending_operation_age_seconds: null, oldest_in_progress_operation_age_seconds: 74, operations_by_type: { move: 212, copy: 98, rename: 611 }, operations_by_status: { success: 918, in_progress: 2, cancelled: 1 }, active_share_uploads: 1,
    stalled_share_uploads: 0, failed_share_uploads_24h: 0, upload_bytes_expected_active: 4e9, upload_bytes_received_active: 1.7e9, oldest_active_upload_age_seconds: 212, checked_at: NOW,
    recent_operation_errors: [
      { source: 'operation', operation: 'copy', status: 'cancelled', target: null, path: '/Family tapes/1994/Christmas morning, first take, digitised.mkv', error: null, occurred_at: NOW - 5 * HOUR },
      { source: 'operation', operation: 'move', status: 'error', target: null, path: '/Photos/2026/12/IMG_4410.HEIC', error: 'The destination already has a file with this name', occurred_at: NOW - 3 * 24 * HOUR },
    ],
  },
}

export const event = (kind: string, at: number, over: Obj = {}) => ({
  kind, at, message: '', severity: null, previous_severity: null, class: null, subject: null, title: null, opened_at: null, evidence: [], subjects: [], version: null, previous_version: null, vault_id: null, vault_name: null, error: null,
  action: null, actor: null, ...over,
})
const FUSE = 'system.fuse.error_rate_high'
const TITLE = 'Files can’t be read or written'

// Newest first, as health.events.list answers.
export const EVENTS = [
  event('sync_failed', NOW - 2 * HOUR, { severity: 'error', vault_id: 4, vault_name: 'Photos', message: 'A sync of vault 4 (\'Photos\') failed.' }),
  event('finding_opened', NOW - 6 * HOUR, { severity: 'error', class: FUSE, subject: '', title: TITLE, opened_at: NOW - 6 * HOUR }),
  event('server_started', NOW - 9.6 * HOUR, { version: '1.45.0', message: 'Vaulthalla started, version 1.45.0.' }),
  event('finding_cleared', NOW - 15 * HOUR, { severity: 'warning', class: FUSE, subject: '', title: TITLE, opened_at: NOW - 17 * HOUR }),
  event('finding_opened', NOW - 17 * HOUR, { severity: 'warning', class: FUSE, subject: '', title: TITLE, opened_at: NOW - 17 * HOUR }),
  event('finding_opened', NOW - 17.5 * HOUR, { severity: 'warning', class: 'system.db.warning', subject: '', title: 'The database needs attention', opened_at: NOW - 17.5 * HOUR }),
]
// With capability health.drilldown a failed sync names its run. One vault failed several times in a row.
export const RUN_EVENTS = [
  ...EVENTS.map(e => (e.kind === 'sync_failed' ? { ...e, run_id: 914, error: 'The bucket answered 503 SlowDown' } : e)),
  ...[3, 3.2, 3.4, 3.6].map((ago, i) => event('sync_failed', NOW - ago * HOUR, { severity: 'error', vault_id: 5, vault_name: 'Family tapes', message: '', run_id: 905 - i })),
].sort((a, b) => b.at - a.at)

const trash = (vault_id: number, name: string, files: number, here: number, bucket: number) => ({ vault_id, name, files, here_bytes: here, bucket_bytes: bucket, keep_seconds: 30 * 24 * HOUR, managed: false })
export const TRASH = { files: 412, here_bytes: 4.1e10, bucket_bytes: 9e9, undecided_bytes: 0, vaults: [trash(4, 'Photos', 210, 1.2e10, 9e9), trash(5, 'Family tapes', 2, 2.8e10, 0), trash(8, 'Music', 200, 1e9, 0)] }
