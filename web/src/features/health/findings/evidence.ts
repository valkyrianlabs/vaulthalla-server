// Why a finding was raised, in words (capability `health.evidence`): the values its rule compared, what it is about, since when,
// and what can be done. Every field is optional, because an older server sends none of them: what isn't there is not mentioned.
// The rule and its threshold are the server's; nothing here knows one. Pure: see evidence.test.ts.
// The fields are read loosely, so this console also works with a contract generated before they existed.
import { formatBytes, formatDateTime, formatDuration, formatInt, formatPercent } from '../../../lib/format.ts'
import { plainError } from '../../../lib/plainError.ts'

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.map(obj) : [])
const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : null)
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)

export interface Evidence {
  rule: string
  label: string
  metricKey: string | null
  value: number | null
  unit: string
  comparison: string | null
  threshold: number | null
  windowSeconds: number | null
}

export interface Subject {
  kind: string
  id: string
  name: string | null
  // Why it is named, in the server's word: "sync_failed".
  reason: string | null
  detail: string | null
  at: number | null
  // The one record it is about (capability `health.drilldown`): for an operation, the row `id` names the table of.
  recordId: string | null
}

export interface Explanation {
  meaning: string | null
  causes: string[]
  steps: string[]
}

export interface Why {
  evidence: Evidence[]
  subjects: Subject[]
  openedAt: number | null
  // How often it opened in the last 7 days, this time included.
  openedOften: number | null
  explanation: Explanation | null
  // Lines for a terminal on the server: shown to be copied, never run.
  shell: { label: string; line: string }[]
}

const words = (v: unknown): string[] => (Array.isArray(v) ? v.map(str).filter((s): s is string => s !== null) : [])

// `entry` is the finding's class in the catalog: an explanation belongs to the class, so a server may send it there.
export const whyOf = (finding: object, entry?: object): Why => {
  const raw = finding as Obj
  const told = obj(raw.explanation ?? (entry as Obj | undefined)?.explanation)
  const explanation = { meaning: str(told.meaning), causes: words(told.causes), steps: words(told.try) }
  return {
    evidence: list(raw.evidence)
      .map(e => ({
        rule: str(e.rule) ?? '',
        label: str(e.label) ?? '',
        metricKey: str(e.metric_key),
        value: num(e.value),
        unit: str(e.unit) ?? 'count',
        comparison: str(e.comparison),
        threshold: num(e.threshold),
        windowSeconds: num(e.window_seconds),
      }))
      .filter(e => e.label),
    subjects: list(raw.subjects)
      .map(s => ({ kind: str(s.kind) ?? '', id: str(s.id) ?? '', name: str(s.name), reason: str(s.reason), detail: plainError(str(s.detail) ?? '') || null, at: num(s.at), recordId: str(s.record_id) }))
      // "The disk", with nothing more to say about it, is what the finding said already.
      .filter(s => (s.id || s.name) && (s.kind !== 'disk' || s.name || s.detail)),
    openedAt: num(raw.opened_at),
    openedOften: num(raw.opened_count_7d),
    explanation: explanation.meaning || explanation.causes.length || explanation.steps.length ? explanation : null,
    shell: list(raw.remedies)
      .filter(r => r.kind === 'shell')
      .map(r => ({ label: str(r.label) ?? '', line: str(r.shell) ?? '' }))
      .filter(r => r.line),
  }
}

// Whole percents, seconds and bytes without decimals that say nothing: "2%", not "2.0%".
export const valueText = (value: number, unit: string) => {
  switch (unit) {
    case 'ratio':
      return formatPercent(value).replace(/\.0%$/, '%')
    case 'bytes':
      return formatBytes(value)
    case 'seconds':
      return formatDuration(value)
    case 'boolean':
      return value ? 'yes' : 'no'
    default:
      return Number.isInteger(value) ? formatInt(value) : value.toFixed(2)
  }
}

const LIMIT: Record<string, string> = { gt: 'above', gte: 'from', lt: 'below', lte: 'at or below' }

// "reported above 2%". Nothing for a yes or no, and nothing where any at all is reported: "3 failed" says enough.
export const limitText = (e: Evidence): string | null => {
  if (e.threshold === null || e.unit === 'boolean' || !e.comparison || !(e.comparison in LIMIT)) return null
  if (e.comparison === 'gt' && e.threshold <= 0) return null
  return `reported ${LIMIT[e.comparison]} ${valueText(e.threshold, e.unit)}${e.comparison === 'gte' ? ' on' : ''}`
}

// "in the last hour"
export const windowText = (seconds: number | null): string | null => {
  if (!seconds) return null
  if (seconds === 3600) return 'in the last hour'
  if (seconds % 86_400 === 0 && seconds > 86_400) return `in the last ${seconds / 86_400} days`
  if (seconds % 3600 === 0) return `in the last ${seconds / 3600} hours`
  return `in the last ${formatDuration(seconds)}`
}

const clock = new Intl.DateTimeFormat(undefined, { timeStyle: 'short' })

// A moment of today is a time of day, any other a date.
export const momentText = (epoch: number, now = Date.now()) => {
  const at = new Date(epoch * 1000)
  return at.toDateString() === new Date(now).toDateString() ? clock.format(at) : formatDateTime(epoch)
}

// "Open since 01:12, 11 h 48 min"
export const openText = (openedAt: number, now = Date.now()) => {
  const seconds = Math.max(0, now / 1000 - openedAt)
  return `Open since ${momentText(openedAt, now)}, ${seconds < 60 ? 'less than a minute' : formatDuration(Math.floor(seconds / 60) * 60)}`
}

// The place of a failed operation in the list on the Activity page, whose section it opens.
export const failureId = (source: string, id: string) => `failure-${source}-${id}`

export const subjectHref = (s: Subject) =>
  // A failing sync is told run by run on the vault's own tab.
  s.kind === 'vault' && /^\d+$/.test(s.id) ? `/vaults/${s.id}${s.reason === 'sync_failed' ? '/sync' : ''}`
  : s.kind === 'operation' && s.recordId ? `/health/activity#${encodeURIComponent(failureId(s.id, s.recordId))}`
  : null
// The server's word for an operation: "rename", "share_upload".
const spoken = (word: string) => word.charAt(0).toUpperCase() + word.slice(1).replaceAll('_', ' ')
export const subjectName = (s: Subject) => (s.kind === 'operation' ? spoken(s.name ?? s.id) : (s.name ?? (s.kind === 'vault' ? `Vault ${s.id}` : s.id)))

// Vaults of which the same is said stand together, so that it is said once.
export const subjectGroups = (subjects: Subject[]): Subject[][] => {
  const out: Subject[][] = []
  for (const s of subjects) {
    const same = s.kind === 'vault' && s.detail ? out.find(g => g[0].kind === 'vault' && g[0].detail === s.detail && g[0].at === s.at) : undefined
    if (same) same.push(s)
    else out.push([s])
  }
  return out
}
