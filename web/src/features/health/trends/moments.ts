// What happened to a metric besides its values: findings about it that opened and cleared, the server starting, its configuration
// changing and syncs failing. From health.events.list, or from the open findings where the server has no such list. Pure: see moments.test.ts.
import { plainError } from '../../../lib/plainError.ts'
import type { Trend } from './series.ts'

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const str = (v: unknown) => (typeof v === 'string' && v ? v : null)

export type MomentKind = 'opened' | 'changed' | 'cleared' | 'started' | 'sync_failed' | 'configured' | 'fix'

export interface Moment {
  kind: MomentKind
  at: number
  title: string
  severity: 'warning' | 'error' | null
  // The finding it is about.
  finding: string | null
  // The run of a sync that failed (capability health.drilldown).
  run?: { vault: number; id: number; name: string }
}

// The time a finding was open, inside the window.
export interface OpenSpan {
  from: number
  to: number
  severity: 'warning' | 'error'
}

export interface Known {
  class: string
  subject: string
  card_id: string
  severity: string
  title: string
  opened_at: number | null
}

const severityOf = (v: unknown): 'warning' | 'error' | null => (v === 'error' || v === 'warning' ? v : null)
// A finding's card, where nothing says it: the class begins with it.
const cardOf = (cls: string, cards: Map<string, string>) => cards.get(cls) ?? cls.split('.').slice(0, 2).join('.')
const about = (trend: Pick<Trend, 'source'> | null, card: string) =>
  trend === null || card === trend.source || (trend.source === 'system.cache' && (card === 'system.fs_cache' || card === 'system.http_cache'))

const KIND: Record<string, MomentKind> = {
  finding_opened: 'opened',
  finding_severity_changed: 'changed',
  finding_cleared: 'cleared',
  server_started: 'started',
  version_changed: 'started',
  sync_failed: 'sync_failed',
  config_changed: 'configured',
  fix: 'fix',
}

// The audit trail's own sentence, which mostly begins with who it was.
const changeText = (message: string, actor: string | null) => {
  const said = plainError(message)
  if (!said) return actor ? `${actor} changed the configuration` : 'The configuration was changed'
  return actor && !said.includes(actor) ? `${said}, by ${actor}` : said
}

const failedSyncs = (name: string, times: number) => (times === 1 ? `A sync of ${name} failed` : `${times} syncs of ${name} failed`)

// For a list: syncs of one vault that failed while nothing else happened are one line, which stands at the newest and leads to its
// run. When a provider is down, several vaults fail in turn: each keeps its one line.
export const grouped = (moments: Moment[]): (Moment & { times: number })[] => {
  const out: (Moment & { times: number })[] = []
  for (const m of moments) {
    let i = out.length - 1
    while (m.run && out[i]?.run && out[i].run!.vault !== m.run.vault) i--
    const times = m.run && out[i]?.run ? out[i].times + 1 : 1
    if (times > 1) out.splice(i, 1)
    out.push({ ...m, times, title: m.run ? failedSyncs(m.run.name, times) : m.title })
  }
  return out
}

export const runHref = (run: NonNullable<Moment['run']>) => `/vaults/${run.vault}/sync?run=${run.id}`

export interface History {
  moments: Moment[]
  open: OpenSpan[]
  // Older moments than this one are not in the answer.
  truncatedAt: number | null
  // This account may not see configuration changes, and the server said so.
  hidesChanges: boolean
}

// `trend`: what it is about; null: findings about anything. `events` is the answer of health.events.list, null where the server has none; `cards` tells a class's card.
export const historyOf = (trend: Pick<Trend, 'source'> | null, [from, to]: [number, number], events: unknown, known: Known[], cards: Map<string, string>): History => {
  const mine = known.filter(f => about(trend, f.card_id) && severityOf(f.severity))
  if (!events) {
    const open = mine.filter(f => f.opened_at !== null && f.opened_at < to)
    return {
      moments: open.filter(f => f.opened_at! >= from).map(f => ({ kind: 'opened' as const, at: f.opened_at!, title: f.title, severity: severityOf(f.severity), finding: f.class })),
      open: open.map(f => ({ from: Math.max(from, f.opened_at!), to, severity: severityOf(f.severity)! })),
      truncatedAt: null,
      hidesChanges: false,
    }
  }
  const answer = obj(events)
  const list = (Array.isArray(answer.events) ? answer.events.map(obj) : [])
    .map(e => ({ kind: KIND[str(e.kind) ?? ''], at: num(e.at), cls: str(e.class), subject: str(e.subject) ?? '', title: str(e.title), openedAt: num(e.opened_at), severity: severityOf(e.severity), version: str(e.version), raw: str(e.kind), vault: num(e.vault_id), vaultName: str(e.vault_name), run: num(e.run_id), message: str(e.message) ?? '', actor: str(e.actor) }))
    .filter((e): e is typeof e & { at: number } => e.at !== null && !!e.kind)
    .sort((a, b) => a.at - b.at)
  const moments: Moment[] = []
  const open: OpenSpan[] = []
  // Which findings are open as the list is read, by class and subject.
  const running = new Map<string, OpenSpan>()
  for (const e of list) {
    if (e.kind === 'started') {
      if (e.at < from || e.at > to) continue
      moments.push({ kind: 'started', at: e.at, title: e.raw === 'version_changed' && e.version ? `The server started with version ${e.version}` : 'The server started', severity: null, finding: null })
      continue
    }
    if (e.kind === 'configured') {
      // Near in time as well: a changed limit is often why a finding opened.
      if (e.at >= from && e.at <= to) moments.push({ kind: 'configured', at: e.at, title: changeText(e.message, e.actor), severity: null, finding: null })
      continue
    }
    if (e.kind === 'fix') {
      // What the server did about a cause it knows, or somebody had done: the server's own sentence says which, and what became of it.
      if (e.at >= from && e.at <= to && e.message) moments.push({ kind: 'fix', at: e.at, title: e.message, severity: null, finding: null })
      continue
    }
    if (e.kind === 'sync_failed') {
      // Near in time, whatever the metric is. Without its run there is nothing to open.
      if (e.run === null || e.vault === null || e.at < from || e.at > to) continue
      const name = e.vaultName ?? `vault ${e.vault}`
      moments.push({ kind: 'sync_failed', at: e.at, title: failedSyncs(name, 1), severity: 'error', finding: null, run: { vault: e.vault, id: e.run, name } })
      continue
    }
    if (!e.cls || !about(trend, cardOf(e.cls, cards))) continue
    const key = `${e.cls}|${e.subject}`
    if (e.at >= from && e.at <= to) moments.push({ kind: e.kind, at: e.at, title: e.title ?? e.cls, severity: e.severity, finding: e.cls })
    const since = running.get(key)
    if (e.kind === 'cleared') {
      open.push(since ? { ...since, to: e.at } : { from: Math.max(from, e.openedAt ?? from), to: e.at, severity: e.severity ?? 'warning' })
      running.delete(key)
    } else if (e.kind === 'opened') running.set(key, { from: Math.max(from, e.at), to, severity: e.severity ?? 'warning' })
    else {
      // It got better or worse: another shade from here on.
      const before = since ?? { from: Math.max(from, e.openedAt ?? from), to, severity: e.severity ?? 'warning' }
      open.push({ ...before, to: e.at })
      running.set(key, { from: e.at, to, severity: e.severity ?? 'warning' })
    }
  }
  open.push(...running.values())
  // Open since before the window began: no event tells it.
  for (const f of mine) {
    const told = list.some(e => e.cls === f.class && e.subject === f.subject)
    if (!told && f.opened_at !== null && f.opened_at < to) open.push({ from: Math.max(from, f.opened_at), to, severity: severityOf(f.severity)! })
  }
  return { moments, open: open.filter(s => s.to > s.from).sort((a, b) => a.from - b.from), truncatedAt: answer.truncated === true && list.length ? list[0].at : null, hidesChanges: Array.isArray(answer.omitted) && answer.omitted.includes('config_changed') }
}

// What happened in the hour before a finding opened, whatever it is about: everything but the finding itself. It was near in time;
// nothing says that it is why.
export const BEFORE_SECONDS = 3600
export const beforeOpening = (finding: { class: string; subject: string }, openedAt: number, events: unknown): Pick<History, 'moments' | 'hidesChanges'> => {
  const answer = obj(events)
  const others = (Array.isArray(answer.events) ? answer.events.map(obj) : []).filter(e => e.kind === 'fix' || e.class !== finding.class || (str(e.subject) ?? '') !== finding.subject)
  return historyOf(null, [openedAt - BEFORE_SECONDS, openedAt], { ...answer, events: others }, [], new Map())
}
