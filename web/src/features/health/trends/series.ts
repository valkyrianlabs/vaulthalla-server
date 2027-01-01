// The recorded series (stats.system.trends): what each is called, which one belongs to a check or a finding's metric, how it is
// read from the answer and what a chart of it needs. Pure: see series.test.ts.
import type { SparkPoint } from '../../../components/ui/sparklineShape.ts'
import { binned, type Sample } from './time.ts'

export const DAY_SECONDS = 86_400

export interface Trend {
  key: string
  label: string
  unit: string
  // The card or subsystem it was measured by: "system.fuse".
  source: string
  points: Sample[]
  // Each point says how many there were in its time (bars), not how it stood at a moment (a line).
  counts: boolean
  // When recording began: a reading carries the end of its step, five minutes or, beyond a week, an hour.
  since?: number
}

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)

// The server's labels are for its own log ("FUSE alertable error rate"); these are for people. One that isn't here keeps the
// server's.
const NAMES: Record<string, string> = {
  connections_active_ws: 'Open sessions',
  connections_human: 'People signed in',
  connections_share: 'Share visitors',
  connections_unauthenticated: 'Sessions not signed in',
  connections_oldest_session_age_seconds: 'Oldest session',
  connections_oldest_unauthenticated_age_seconds: 'Oldest session not signed in',
  threadpool_queue_depth: 'Jobs waiting for a worker',
  threadpool_pressure: 'Jobs waiting per worker',
  fuse_ops_per_second: 'Filesystem operations',
  fuse_total_ops: 'Filesystem operations, counted',
  fuse_error_rate: 'Failed filesystem operations',
  fuse_raw_error_rate: 'Filesystem operations with any error',
  fuse_expected_error_rate: 'Filesystem operations with an expected error',
  fuse_latency_avg_ms: 'Filesystem latency',
  fuse_read_bytes_per_second: 'Read through the filesystem',
  fuse_write_bytes_per_second: 'Written through the filesystem',
  fs_cache_hit_rate: 'Filesystem cache hits',
  fs_cache_occupancy: 'Filesystem cache, share used',
  fs_cache_used_bytes: 'Filesystem cache size',
  http_cache_hit_rate: 'Preview cache hits',
  http_cache_occupancy: 'Preview cache, share used',
  http_cache_used_bytes: 'Preview cache size',
  db_connections_total: 'Database connections',
  db_connections_active: 'Busy database connections',
  db_connection_pressure: 'Database connections, share used',
  db_cache_hit_ratio: 'Database cache hits',
  db_oldest_transaction_age_seconds: 'Oldest database transaction',
  db_size_bytes: 'Database size',
  db_slow_queries: 'Slow database queries',
  db_deadlocks_total: 'Database deadlocks, counted',
  db_temp_bytes_total: 'Database temporary files, counted',
  operations_in_progress: 'Operations in progress',
  operations_pending: 'Operations waiting',
  operations_stalled: 'Operations that don’t move',
  operations_failed: 'Failed operations over time',
  operations_failed_24h: 'Failed operations in 24 hours',
  operations_oldest_active_age_seconds: 'Oldest running operation',
  operations_oldest_pending_age_seconds: 'Oldest waiting operation',
  retention_trash_bytes: 'Size of the trash',
  retention_trash_count: 'Files in the trash',
  retention_trash_overdue_count: 'Trash past its time, files',
  retention_trash_overdue_bytes: 'Trash past its time, size',
  retention_oldest_trash_age_seconds: 'Oldest file in the trash',
  retention_cache_bytes: 'Cached files, size',
  retention_cache_expired: 'Cached files past their time',
  retention_sync_backlog: 'Sync history past its time',
  retention_audit_backlog: 'Audit trail past its time',
  retention_oldest_audit_age_seconds: 'Oldest audit entry',
  retention_share_access_events: 'Share visits on record',
  retention_oldest_share_event_age_seconds: 'Oldest share visit on record',
  storage_vaults_total: 'Vaults',
  storage_vaults_active: 'Active vaults',
  storage_vaults_degraded: 'Vaults with a warning',
  storage_vaults_error: 'Vaults in error',
}

// The groups of the list of every trend, by what measured them.
const GROUPS: [string, string][] = [
  ['system.fuse', 'Filesystem'],
  ['system.cache', 'Caches'],
  ['system.operations', 'Operations'],
  ['system.connections', 'Sessions'],
  ['system.threadpools', 'Workers'],
  ['system.db', 'Database'],
  ['system.storage', 'Vaults'],
  ['system.retention', 'Trash and cleanup'],
]

export const groupOf = (trend: Trend) => GROUPS.find(([source]) => source === trend.source)?.[1] ?? 'Other'

// Every trend under its group, groups in a fixed order and trends by name.
export const groupTrends = (trends: Iterable<Trend>): { title: string; trends: Trend[] }[] => {
  const all = [...trends].sort((a, b) => a.label.localeCompare(b.label))
  return [...GROUPS.map(([, title]) => title), 'Other'].map(title => ({ title, trends: all.filter(t => groupOf(t) === title) })).filter(g => g.trends.length)
}

// Jobs per worker is recorded as a ratio, but 2.0 is two jobs and not 200%.
const unitOf = (key: string, unit: unknown) => (/^threadpool_.*pressure/.test(key) ? 'count' : typeof unit === 'string' ? unit : '')

export interface DayTrends {
  // The end of the window, epoch seconds.
  until: number
  // How far back it goes.
  hours: number
  series: Map<string, Trend>
}

const COUNTS = new Set(['operations_failed'])

// A trend in one number: its last reading, or how many there were in all. null: nothing was recorded.
export const readingOf = ({ points, counts }: Trend): number | null =>
  !points.length ? null : counts ? points.reduce((sum, p) => sum + p.v, 0) : points[points.length - 1].v

export const parseTrends = (stats: unknown, now = Date.now()): DayTrends => {
  const raw = obj(stats)
  const until = num(raw.checked_at) ?? Math.floor(now / 1000)
  const hours = num(raw.window_hours) ?? 24
  const series = new Map<string, Trend>()
  for (const s of Array.isArray(raw.series) ? raw.series.map(obj) : []) {
    if (typeof s.key !== 'string' || !s.key) continue
    const read = (Array.isArray(s.points) ? s.points.map(obj) : [])
      .map(p => ({ t: num(p.created_at), v: num(p.value), min: num(p.min), avg: num(p.avg), max: num(p.max) }))
      .filter((p): p is typeof p & { t: number; v: number } => p.t !== null && p.v !== null)
    // The step that is still running carries its end: nothing was read in the future.
    const points = read.map(p => ({ ...p, t: Math.min(p.t, until) }))
    const counts = COUNTS.has(s.key)
    series.set(s.key, { key: s.key, label: NAMES[s.key] ?? (typeof s.label === 'string' && s.label ? s.label : s.key), unit: unitOf(s.key, s.unit), source: typeof s.snapshot_type === 'string' ? s.snapshot_type : '', points: counts ? binned(points, until, hours) : points, counts, since: read.length ? read[0].t - (hours <= 168 ? 300 : 3600) : undefined })
  }
  return { until, hours, series }
}

// A card's metric and the series that recorded the same thing. More than one where a rule may compare another unit of it.
const RECORDED: Record<string, string[]> = {
  'system.threadpools|pressure': ['threadpool_pressure'],
  'system.threadpools|queue': ['threadpool_queue_depth'],
  'system.connections|sessions': ['connections_active_ws'],
  'system.connections|unauthenticated': ['connections_unauthenticated'],
  'system.fuse|alertable_error_rate': ['fuse_error_rate'],
  'system.fuse|avg_latency': ['fuse_latency_avg_ms'],
  'system.db|connections': ['db_connection_pressure', 'db_connections_total'],
  'system.db|oldest_tx': ['db_oldest_transaction_age_seconds'],
  'system.db|cache_hit': ['db_cache_hit_ratio'],
  'system.retention|overdue': ['retention_trash_overdue_count'],
  'system.retention|sync_backlog': ['retention_sync_backlog'],
  'system.retention|audit_backlog': ['retention_audit_backlog'],
  'system.retention|cache_expired': ['retention_cache_expired'],
  'system.operations|pending': ['operations_pending'],
  'system.operations|in_progress': ['operations_in_progress'],
  'system.operations|stalled': ['operations_stalled'],
  'system.operations|failed_24h': ['operations_failed_24h'],
}

// The series behind a finding's metric; `unit` prefers the one a rule's threshold can be drawn on.
export const trendFor = (trends: DayTrends | undefined, cardId: string, metricKey: string | null, unit?: string): Trend | undefined => {
  if (!trends || !metricKey) return undefined
  const recorded = (RECORDED[`${cardId}|${metricKey}`] ?? []).map(key => trends.series.get(key)).filter((t): t is Trend => !!t && t.points.length > 1)
  return recorded.find(t => t.unit === unit) ?? recorded[0]
}

export const sparkPoints = (trend: Trend): SparkPoint[] => trend.points.map(p => ({ at: p.t, value: p.v }))

// From zero, so that a quiet line is low and flat instead of filling its box with noise.
export const sparkDomain = (trend: Trend): [number, number] => {
  const highest = Math.max(0, ...trend.points.map(p => p.v))
  return [Math.min(0, ...trend.points.map(p => p.v)), highest || 1]
}
