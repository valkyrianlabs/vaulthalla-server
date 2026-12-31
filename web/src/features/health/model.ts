// Health data helpers. The backend owns every severity; nothing here invents one. Missing values stay null so
// the UI renders them as "not available".

import { formatMoney } from '../../lib/format.ts'
import { severityTone, type Tone } from '../../lib/tone.ts'
import type { HealthState } from '../../components/ui/healthState.ts'

export type Severity = 'healthy' | 'info' | 'warning' | 'error' | 'unknown' | 'unavailable'

export interface Metric {
  key: string
  label: string
  value: string
  unit: string | null
  tone: Severity
  numeric: number | null
  href: string | null
}

export interface SeriesPoint {
  t: number
  v: number
}

export interface Series {
  key: string
  label: string
  unit: string
  points: SeriesPoint[]
}

export interface Issue {
  code: string
  severity: Severity
  message: string
  href: string | null
  cardId: string | null
  title: string | null
  metricKey: string | null
}

export interface Card {
  id: string
  sectionId: string
  title: string
  description: string
  href: string
  variant: string
  size: string
  severity: Severity
  available: boolean
  unavailableReason: string | null
  summary: string
  metrics: Metric[]
  series: Series[]
  warnings: Issue[]
  errors: Issue[]
  checkedAt: number | string | null
}

export interface Overview {
  overallStatus: Severity
  warningCount: number | null
  errorCount: number | null
  checkedAt: number | string | null
  attention: Issue[]
  cards: Card[]
}

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const str = (v: unknown, fallback = '') => (typeof v === 'string' ? v : fallback)
const strOrNull = (v: unknown) => (typeof v === 'string' && v ? v : null)
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const arr = (v: unknown) => (Array.isArray(v) ? v : [])
const stamp = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && v ? v : null)

export const asSeverity = (v: unknown): Severity =>
  v === 'healthy' || v === 'info' || v === 'warning' || v === 'error' || v === 'unavailable' ? v : 'unknown'

const parseIssue = (raw: unknown): Issue => {
  const d = obj(raw)
  return {
    code: str(d.code),
    severity: asSeverity(d.severity),
    message: str(d.message),
    href: strOrNull(d.href),
    cardId: strOrNull(d.card_id),
    title: strOrNull(d.title),
    metricKey: strOrNull(d.metric_key),
  }
}

const parseMetric = (raw: unknown): Metric => {
  const d = obj(raw)
  return {
    key: str(d.key),
    label: str(d.label),
    value: str(d.value),
    unit: strOrNull(d.unit),
    tone: asSeverity(d.tone),
    numeric: num(d.numeric_value),
    href: strOrNull(d.href),
  }
}

const parseSeries = (raw: unknown): Series => {
  const d = obj(raw)
  return {
    key: str(d.key),
    label: str(d.label),
    unit: str(d.unit),
    points: arr(d.points)
      .map(p => ({ t: num(obj(p).created_at), v: num(obj(p).value) }))
      .filter((p): p is SeriesPoint => p.t !== null && p.v !== null),
  }
}

export const parseCard = (raw: unknown): Card => {
  const d = obj(raw)
  return {
    id: str(d.id),
    sectionId: str(d.section_id),
    title: str(d.title),
    description: str(d.description),
    href: str(d.href),
    variant: str(d.variant),
    size: str(d.size),
    severity: asSeverity(d.severity),
    // Only an explicit `true` counts as available; a missing flag is not a healthy card.
    available: d.available === true,
    unavailableReason: strOrNull(d.unavailable_reason),
    summary: str(d.summary),
    metrics: arr(d.metrics).map(parseMetric),
    series: arr(d.series).map(parseSeries),
    warnings: arr(d.warnings).map(parseIssue),
    errors: arr(d.errors).map(parseIssue),
    checkedAt: stamp(d.checked_at),
  }
}

export const parseOverview = (raw: unknown): Overview => {
  const d = obj(raw)
  return {
    overallStatus: asSeverity(d.overall_status),
    warningCount: num(d.warning_count),
    errorCount: num(d.error_count),
    checkedAt: stamp(d.checked_at),
    attention: arr(d.attention).map(parseIssue),
    cards: arr(d.cards).map(parseCard),
  }
}

export const SEVERITY_RANK: Record<Severity, number> = { error: 5, warning: 4, unknown: 3, info: 2, unavailable: 1, healthy: 0 }

export const sortIssues = <T extends { severity: Severity }>(issues: T[]) =>
  [...issues].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])

export const metricOf = (card: Card | undefined, key: string): Metric | undefined => card?.metrics.find(m => m.key === key)
export const metricNumber = (card: Card | undefined, key: string): number | null => metricOf(card, key)?.numeric ?? null

// The count that says whether anything happened there yet. Zero is what the server's "info" means on these cards.
const TRAFFIC: Record<string, string> = {
  'system.fuse': 'ops',
  'system.fs_cache': 'requests',
  'system.http_cache': 'requests',
  'system.pricing_budget': 'active_policies',
  'system.pricing_providers': 'provider_policies',
  'system.pricing_vaults': 'tracked_vaults',
}

// A card's state in the words an operator can act on. The severity is the server's; "info" is its way to say that nothing is
// wrong but there is a note, so it reads Idle where nothing happened yet and Healthy elsewhere, never Unknown.
export const cardState = (card: Card | undefined): HealthState => {
  if (!card || !card.available) return 'unknown'
  switch (card.severity) {
    case 'healthy':
      return 'healthy'
    case 'info':
      return card.id in TRAFFIC && metricNumber(card, TRAFFIC[card.id]) === 0 ? 'idle' : 'healthy'
    case 'warning':
      return 'warning'
    case 'error':
      return 'critical'
    default:
      return 'unknown'
  }
}

const HEALTHY_WORDS = new Set(['healthy', 'normal', 'ready'])
// Something that happens or happened, or was chosen: a fact, neither good nor bad.
const NEUTRAL_WORDS = new Set(['info', 'syncing', 'success', 'cancelled', 'canceled', 'inactive', 'disabled'])

// A raw status word of a detail payload (a pool's `idle`, a backend's `degraded`): one of the five states, or the server's own
// word with a tone. The tones mirror core's dashboardOverviewSeverityFromStatus.
export const statusMark = (status: string | null | undefined): { state: HealthState } | { tone: Tone; word: string } => {
  if (!status || status === 'unknown') return { state: 'unknown' }
  if (HEALTHY_WORDS.has(status)) return { state: 'healthy' }
  if (status === 'idle' || status === 'warning' || status === 'critical') return { state: status }
  if (NEUTRAL_WORDS.has(status)) return { tone: 'neutral', word: status }
  return { tone: severityTone(status), word: status }
}

// Drilldown links come from the daemon as console routes (/health/*, /cost).
export const healthHref = (href: string | null | undefined, fallback = '/health'): string => href || fallback

const UNKNOWN_WORDS = new Set(['', 'unknown', 'n/a', 'not available', 'unavailable'])

// Money metrics carry numeric_value plus their ISO currency as the unit.
const CURRENCY_UNIT = /^[A-Z]{3}$/

// A metric's display string. Unknown words become null ("not available"); money is formatted from its number and
// currency in the viewer's locale.
export const metricDisplay = (metric: Pick<Metric, 'value' | 'unit' | 'numeric'>): string | null => {
  const value = metric.value.trim()
  if (UNKNOWN_WORDS.has(value.toLowerCase())) return null
  if (metric.unit && CURRENCY_UNIT.test(metric.unit) && metric.numeric !== null) return formatMoney(metric.numeric, metric.unit)
  return value
}
