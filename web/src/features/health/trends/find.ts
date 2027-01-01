// Finding a trend among all of them: by the part that measured it, and by a finding's metric. Apart from series.ts, because only what
// opens later looks for one. Pure: see series.test.ts.
import type { DayTrends, Trend } from './series.ts'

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
  // When they failed says more than how many it were at each moment.
  'system.operations|failed_24h': ['operations_failed', 'operations_failed_24h'],
}

// The series behind a finding's metric; `unit` prefers the one a rule's threshold can be drawn on.
export const trendFor = (trends: DayTrends | undefined, cardId: string, metricKey: string | null, unit?: string): Trend | undefined => {
  if (!trends || !metricKey) return undefined
  const recorded = (RECORDED[`${cardId}|${metricKey}`] ?? []).map(key => trends.series.get(key)).filter((t): t is Trend => !!t && (t.counts ? t.points.some(p => p.v > 0) : t.points.length > 1))
  return recorded.find(t => t.unit === unit) ?? recorded[0]
}
