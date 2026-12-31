// The recorded series of the last day (stats.system.trends): which one belongs to a check or a finding's metric, how it is read
// from the answer and what a chart of it needs. Pure: see trends.test.ts.
import type { SparkPoint } from '../../../components/ui/sparklineShape.ts'

export const DAY_SECONDS = 86_400

export interface Trend {
  key: string
  label: string
  unit: string
  points: { t: number; v: number }[]
}

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)

export interface DayTrends {
  // The end of the window, epoch seconds.
  until: number
  series: Map<string, Trend>
}

export const parseTrends = (stats: unknown, now = Date.now()): DayTrends => {
  const raw = obj(stats)
  const series = new Map<string, Trend>()
  for (const s of Array.isArray(raw.series) ? raw.series.map(obj) : []) {
    if (typeof s.key !== 'string' || !s.key) continue
    const points = (Array.isArray(s.points) ? s.points.map(obj) : [])
      .map(p => ({ t: num(p.created_at), v: num(p.value) }))
      .filter((p): p is { t: number; v: number } => p.t !== null && p.v !== null)
    series.set(s.key, { key: s.key, label: typeof s.label === 'string' && s.label ? s.label : s.key, unit: typeof s.unit === 'string' ? s.unit : '', points })
  }
  return { until: num(raw.checked_at) ?? Math.floor(now / 1000), series }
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
