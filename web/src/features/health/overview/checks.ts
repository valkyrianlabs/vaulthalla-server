// The seven checks of the overview, each in one row: the worst thing there is to say about it, its state and the metric its
// sparkline shows. Severities, findings and values are the server's; this only sorts them and puts them in words. Pure: see
// checks.test.ts.
import { formatBytes, formatInt } from '../../../lib/format.ts'
import type { HealthState } from '../../../components/ui/healthState.ts'
import { cardState, metricDisplay, metricNumber, metricOf, type Card, type Overview } from '../model.ts'

export type CheckId = 'runtime' | 'filesystem' | 'storage' | 'database' | 'operations' | 'sync' | 'cost'

interface CheckDef {
  id: CheckId
  name: string
  // The server's cards behind it, the leading one first.
  cards: string[]
  href: string
  // The recorded series of its lead metric, where there is one.
  trend?: string
}

export const CHECKS: CheckDef[] = [
  { id: 'runtime', name: 'Runtime', cards: ['system.health', 'system.threadpools', 'system.connections', 'system.trends'], href: '/health/runtime', trend: 'connections_active_ws' },
  { id: 'filesystem', name: 'Filesystem', cards: ['system.fuse', 'system.fs_cache', 'system.http_cache'], href: '/health/filesystem', trend: 'fuse_latency_avg_ms' },
  { id: 'storage', name: 'Storage', cards: ['system.storage', 'system.retention'], href: '/health/storage' },
  { id: 'database', name: 'Database', cards: ['system.db'], href: '/health/database', trend: 'db_connections_total' },
  { id: 'operations', name: 'Operations', cards: ['system.operations'], href: '/health/activity', trend: 'operations_in_progress' },
  { id: 'sync', name: 'Sync', cards: [], href: '/sync' },
  {
    id: 'cost',
    name: 'Cost',
    cards: ['system.pricing_budget', 'system.pricing_alerts', 'system.pricing_vaults', 'system.pricing_catalog', 'system.pricing_overrides', 'system.pricing_providers'],
    href: '/cost',
  },
]

export const OVERVIEW_PAYLOAD = {
  scope: 'system',
  mode: 'dashboard_home',
  cards: CHECKS.flatMap(c => c.cards).map(id => ({ id, size: '2x1', variant: id === 'system.health' ? 'hero' : 'tiles' })),
} as const

// Raised on the storage card, but about files on their way between this server, its buckets and other servers.
const SYNC_CLASSES = new Set(
  ['sync_failing', 'sync_stalling', 'sync_stands_still', 'bucket_ahead', 'bucket_stopped', 'files_unsent', 'never_sent', 'server_joined', 'outside_changes', 'opaque_copy_behind', 'opaque_copy_removed'].map(
    c => `system.storage.${c}`,
  ),
)

// A card that could not be built raises "<card>.unavailable": nothing is known to be wrong, so the check is Unknown.
const unchecked = (cls: string) => cls.endsWith('.unavailable')

export interface CheckFinding {
  class: string
  card_id: string
  severity: string
  message: string
}

export const checkIdOf = (finding: Pick<CheckFinding, 'class' | 'card_id'>): CheckId | null =>
  SYNC_CLASSES.has(finding.class) ? 'sync' : (CHECKS.find(c => c.cards.includes(finding.card_id))?.id ?? null)

export interface CheckContext {
  // Worst first.
  findings: CheckFinding[]
  // This server's disk; null while it isn't known.
  disk?: { free_bytes: number; size_bytes: number } | null
  // What the sidebar's Sync entry says while files are on their way.
  syncing?: string | null
}

export interface CheckRow {
  id: CheckId
  state: HealthState
  // In place of the state's own word, where that would claim more than is known.
  word: string | null
  fact: string
  // What the check's own page says first while nothing is wrong. Defaults to the fact.
  lead: string | null
  // The lead metric now: what the sparkline shows, where there is one.
  figure: string | null
}

const RANK: Record<HealthState, number> = { critical: 4, warning: 3, unknown: 2, healthy: 1, idle: 0 }
const worst = (states: HealthState[]) => states.reduce((a, b) => (RANK[b] > RANK[a] ? b : a))

const stateOf = (def: CheckDef, overview: Overview, ctx: CheckContext): HealthState => {
  const own = ctx.findings.filter(f => checkIdOf(f) === def.id)
  if (own.length) return worst(own.map(f => (unchecked(f.class) ? 'unknown' : f.severity === 'error' ? 'critical' : 'warning')))
  const card = (id: string) => overview.cards.find(c => c.id === id)
  if (def.id === 'sync') {
    const buckets = metricNumber(card('system.storage'), 's3')
    return buckets === null ? 'unknown' : buckets > 0 ? 'healthy' : 'idle'
  }
  const states = def.cards.map(id => {
    const state = cardState(card(id))
    // The card is worse than anything this check has a finding for: the finding is another check's (a failing sync on the
    // storage card).
    const elsewhere = (state === 'warning' || state === 'critical') && ctx.findings.some(f => f.card_id === id)
    return elsewhere ? 'healthy' : state
  })
  // Caches nobody used yet don't make a filesystem idle, and a quiet leading card isn't healthy because of them.
  const known = worst(states)
  return known === 'healthy' && states[0] === 'idle' ? 'idle' : known
}

const count = (n: number, one: string, many = `${one}s`) => `${formatInt(n)} ${n === 1 ? one : many}`
const join = (...parts: (string | null | undefined | false)[]) => parts.filter(Boolean).join(', ') || null

type Card_ = (id: string) => Card | undefined

// What there is to say while nothing is wrong. null: the server didn't measure it.
const quiet: Record<CheckId, (card: Card_, ctx: CheckContext) => { fact: string | null; figure: string | null; lead?: string | null }> = {
  runtime: card => {
    const services = /^(\d+)\s*\/\s*(\d+)$/.exec(metricOf(card('system.health'), 'services')?.value ?? '')
    const sessions = metricNumber(card('system.connections'), 'sessions')
    return {
      fact: services && `${services[1]} of ${services[2]} services running`,
      lead: services && (services[1] === services[2] ? `All ${services[2]} services are running` : `${services[1]} of ${services[2]} services are running`),
      figure: sessions === null ? null : count(sessions, 'session'),
    }
  },
  filesystem: card => {
    const fuse = card('system.fuse')
    const errors = metricNumber(fuse, 'alertable_errors')
    const ops = metricNumber(fuse, 'ops')
    const latency = metricOf(fuse, 'avg_latency')
    return {
      fact: ops === 0 ? 'No traffic since the server started' : errors === null ? null : errors === 0 ? 'Nothing failed in the last hour' : `${count(errors, 'operation')} failed in the last hour`,
      figure: ops && latency ? metricDisplay(latency) && `${metricDisplay(latency)} average` : null,
    }
  },
  storage: (card, ctx) => {
    const vaults = metricNumber(card('system.storage'), 'vaults')
    const disk = ctx.disk && ctx.disk.size_bytes > 0 ? `${formatBytes(ctx.disk.free_bytes)} free of ${formatBytes(ctx.disk.size_bytes)}` : null
    const held = vaults === null ? null : count(vaults, 'vault')
    return disk ? { fact: disk, figure: held, lead: `${formatBytes(ctx.disk!.free_bytes)} of ${formatBytes(ctx.disk!.size_bytes)} is free` } : { fact: held, figure: null }
  },
  database: card => {
    const db = card('system.db')
    const inUse = metricNumber(db, 'connections')
    const max = metricNumber(db, 'max_connections')
    const cached = metricNumber(db, 'cache_hit') === null ? null : metricDisplay(metricOf(db, 'cache_hit')!)
    return {
      lead: inUse === null ? null : `Connected, with ${max ? `${formatInt(inUse)} of ${formatInt(max)} connections` : count(inUse, 'connection')} in use`,
      fact: inUse === null ? null : cached ? `${cached} of reads came from cache` : 'Connected',
      figure: inUse === null ? null : max ? `${formatInt(inUse)} of ${formatInt(max)} connections` : count(inUse, 'connection'),
    }
  },
  operations: (card, ctx) => {
    const ops = card('system.operations')
    const [failed, running, waiting, stalled, uploads] = ['failed_24h', 'in_progress', 'pending', 'stalled', 'stalled_uploads'].map(key => metricNumber(ops, key))
    // What stalled is counted as running or waiting, too; uploads that did aren't.
    const others = (running ?? 0) + (waiting ?? 0) - ((stalled ?? 0) - (uploads ?? 0))
    const queue = () => join(running ? `${formatInt(running)} running` : null, waiting ? `${formatInt(waiting)} waiting` : null)
    return {
      fact: failed === null ? null : failed === 0 ? 'Nothing failed in 24 hours' : `${formatInt(failed)} failed in 24 hours`,
      figure:
        stalled ? join(`${formatInt(stalled)} stalled`, others > 0 && count(others, 'other'))
        // The findings can be newer than the card.
        : running === null && waiting === null ? null
        : (queue() ?? (ctx.findings.some(f => f.class === 'system.operations.stalled') ? null : 'Queue idle')),
    }
  },
  sync: (card, ctx) => {
    const buckets = metricNumber(card('system.storage'), 's3')
    return {
      fact: buckets === null ? null : buckets === 0 ? 'No vault has a bucket' : `${count(buckets, 'vault')} with a bucket`,
      figure: ctx.syncing ? ctx.syncing.charAt(0).toUpperCase() + ctx.syncing.slice(1) : null,
    }
  },
  cost: card => {
    const budget = card('system.pricing_budget')
    const policies = metricNumber(budget, 'active_policies')
    const month = metricOf(budget, 'monthly_spend')
    const spent = month ? metricDisplay(month) : null
    if (policies === 0) return { fact: 'No budget is set', figure: spent && `${spent} this month` }
    return { fact: spent ? `${spent} spent this month` : policies === null ? null : 'Within budget', figure: policies === null ? null : count(policies, 'budget') }
  },
}

export const checkRows = (overview: Overview, ctx: CheckContext): CheckRow[] => {
  const card: Card_ = id => overview.cards.find(c => c.id === id)
  return CHECKS.map(def => {
    const state = stateOf(def, overview, ctx)
    const own = ctx.findings.filter(f => checkIdOf(f) === def.id)
    const calm = quiet[def.id](card, ctx)
    return {
      id: def.id,
      state,
      // Nothing reports a problem: that isn't the same as every file being where it belongs.
      word: def.id === 'sync' && state === 'healthy' ? 'No sync problems' : null,
      // One that could not be checked is only the worst fact while nothing else is wrong.
      fact: (own.find(f => !unchecked(f.class)) ?? own[0])?.message ?? calm.fact ?? card(def.cards[0])?.unavailableReason ?? 'Not measured',
      figure: calm.figure,
      lead: calm.lead ?? null,
    }
  })
}

export interface Headline {
  state: HealthState
  title: string
  detail: string | null
}

// The one answer to "is anything wrong". What nobody acknowledged or silenced asks for a person; the rest is still open and is
// counted, but isn't news.
export const headline = (rows: CheckRow[], findings: { severity: string; state: string }[]): Headline => {
  const state = findings.length ? (findings.some(f => f.severity === 'error') ? 'critical' : 'warning') : null
  const fresh = findings.filter(f => f.state === 'active').length
  // "Already seen" is what somebody acknowledged. A silenced finding is counted as silenced, nowhere else.
  const seen = findings.filter(f => f.state === 'acknowledged').length
  const silenced = findings.length - fresh - seen
  if (state && fresh) return { state, title: `${formatInt(fresh)} ${fresh === 1 ? 'thing needs' : 'things need'} attention`, detail: seen ? `${formatInt(seen)} more already seen` : null }
  if (state) return { state, title: 'Nothing new', detail: seen ? `${count(seen, 'problem')} still open, already seen` : `${formatInt(silenced)} silenced, still open` }
  // A server can mark a check without sending a finding for it. Its chip shows that, so the title does too: "All is well"
  // never stands beside a Warning.
  const marked = rows.filter(r => r.state === 'critical' || r.state === 'warning')
  if (marked.length) return { state: marked.some(r => r.state === 'critical') ? 'critical' : 'warning', title: `${count(marked.length, 'check')} ${marked.length === 1 ? 'needs' : 'need'} a look`, detail: marked.length === 1 ? marked[0].fact : null }
  const unknown = rows.filter(r => r.state === 'unknown').length
  if (unknown) return { state: 'unknown', title: `${count(unknown, 'check')} can’t report`, detail: 'The others found nothing wrong' }
  return { state: 'healthy', title: 'All is well', detail: null }
}
