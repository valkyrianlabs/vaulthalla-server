// The page of each part of the server's health: which checks it answers for, what it says first and the few figures it shows.
// Values, severities and findings are the server's. Pure: see pages.test.ts.
import type { Overview } from './model.ts'
import { metricNumber } from './model.ts'
import { movedHref } from './moved.ts'
import { checkIdOf, headline, type CheckFinding, type CheckId, type CheckRow, type Headline } from './overview/checks.ts'

export interface HealthPage {
  href: string
  name: string
  // The check it is about, then the ones whose findings the server also sends here.
  checks: CheckId[]
  figures: FigureDef[]
}

export interface FigureDef {
  // The recorded series behind it.
  series: string
  label: string
  // The card's reading of the same thing, fresher than the last recorded one, and the time it is about.
  now?: { card: string; metric: string; unit: string; window: string }
  // What the value stands for: "of 100", "per second".
  hint?: { card: string; metric: string; text: (value: number) => string }
  // Why there is no reading, where that is normal.
  missing?: string
}

const now = (card: string, metric: string, unit: string, window = 'now') => ({ card, metric, unit, window })

export const PAGES: HealthPage[] = [
  {
    href: '/health/runtime',
    name: 'Runtime',
    checks: ['runtime'],
    figures: [
      { series: 'connections_active_ws', label: 'Open sessions', now: now('system.connections', 'sessions', 'count') },
      { series: 'threadpool_queue_depth', label: 'Jobs waiting for a worker', now: now('system.threadpools', 'queue', 'count') },
      { series: 'connections_unauthenticated', label: 'Sessions not signed in', now: now('system.connections', 'unauthenticated', 'count') },
    ],
  },
  {
    href: '/health/filesystem',
    name: 'Filesystem',
    checks: ['filesystem'],
    figures: [
      { series: 'fuse_error_rate', label: 'Failed operations', now: now('system.fuse', 'alertable_error_rate', 'ratio', 'in the last hour'), missing: 'Too few in the last hour to tell' },
      { series: 'fuse_ops_per_second', label: 'Operations' },
      { series: 'fuse_latency_avg_ms', label: 'Average latency' },
      { series: 'fs_cache_hit_rate', label: 'Reads answered from cache' },
    ],
  },
  {
    href: '/health/storage',
    name: 'Storage',
    // Findings about syncs and buckets are raised by the storage card, and their remedies lead here.
    checks: ['storage', 'sync'],
    figures: [
      { series: 'retention_trash_bytes', label: 'In the trash', now: now('system.retention', 'trash_bytes', 'bytes') },
      { series: 'retention_cache_bytes', label: 'Cached files', now: now('system.retention', 'cache_bytes', 'bytes') },
    ],
  },
  {
    href: '/health/database',
    name: 'Database',
    checks: ['database'],
    figures: [
      {
        series: 'db_connections_total',
        label: 'Connections in use',
        now: now('system.db', 'connections', 'count'),
        hint: { card: 'system.db', metric: 'max_connections', text: max => `of ${max}` },
      },
      { series: 'db_oldest_transaction_age_seconds', label: 'Oldest open transaction', now: now('system.db', 'oldest_tx', 'seconds'), missing: 'None is open' },
      { series: 'db_size_bytes', label: 'Size', now: now('system.db', 'size', 'bytes') },
      // Shown and never judged: how PostgreSQL caches isn't this server's to answer for.
      { series: 'db_cache_hit_ratio', label: 'Reads answered from cache', now: now('system.db', 'cache_hit', 'ratio', 'in the last hour'), missing: 'Too few reads in the last hour to tell' },
    ],
  },
  {
    href: '/health/activity',
    name: 'Activity',
    checks: ['operations'],
    figures: [
      { series: 'operations_in_progress', label: 'Running', now: now('system.operations', 'in_progress', 'count') },
      { series: 'operations_pending', label: 'Waiting', now: now('system.operations', 'pending', 'count') },
      { series: 'operations_failed_24h', label: 'Failed', now: now('system.operations', 'failed_24h', 'count', 'in the last 24 hours') },
    ],
  },
]

export const pageAt = (pathname: string) => PAGES.find(p => p.href === pathname)

export const onPage = (page: HealthPage, finding: Pick<CheckFinding, 'class' | 'card_id'>) => {
  const check = checkIdOf(finding)
  return check !== null && page.checks.includes(check)
}

type Raised = CheckFinding & { state: string; title: string; class_title: string }

const unchecked = (f: Raised) => f.class.endsWith('.unavailable')

// The page's one sentence: the finding while there is one, their number while there are more, else what the check measured.
export const pageHeadline = (page: HealthPage, rows: CheckRow[], findings: Raised[]): Headline => {
  const own = findings.filter(f => onPage(page, f) && !unchecked(f))
  if (own.length) {
    const fresh = own.filter(f => f.state === 'active')
    const said = headline([], own)
    return fresh.length === 1 ? { ...said, title: fresh[0].class_title || fresh[0].title } : said
  }
  const row = rows.find(r => r.id === page.checks[0])
  if (!row || row.state === 'unknown') return { state: 'unknown', title: `${page.name} can’t be checked`, detail: row?.fact ?? null }
  return { state: row.state, title: row.lead ?? row.fact, detail: null }
}

// The card's reading for a figure; null where the server didn't measure it.
export const figureNow = (def: FigureDef, overview: Overview | undefined) =>
  def.now ? metricNumber(overview?.cards.find(c => c.id === def.now!.card), def.now.metric) : null

// The sections a page's own first card is about: they have no place of their own below, the page itself is it.
const TOP = new Set(['', 'system-health', 'fuse', 'storage-backend', 'operation-queue'])

// Whether a link only leads to the top of the page it stands on.
export const leadsHere = (href: string, pathname: string) => {
  const [path, hash = ''] = movedHref(href).split('#')
  return path === pathname && TOP.has(hash)
}
