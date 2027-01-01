// A vault's recorded sync runs (ws stats.vault.sync.runs, capability health.drilldown): what each reads as. Pure: see model.test.ts.
import type { WsModels } from '@/util/generated/wsContract'
import type { Tone } from '../../../../lib/tone.ts'
import { formatBytes, formatDateTime, formatDuration, formatInt, formatTime } from '../../../../lib/format.ts'
import { plainError } from '../../../../lib/plainError.ts'

export type SyncRun = WsModels['SyncRun']
export type RunState = SyncRun['status'] | 'silent'

export const RUNS_CAPABILITY = 'health.drilldown'

// A transfer gives a sign of life every half minute and a listing less often. After this long without one, the server most
// likely stopped in the middle of the run, and nothing will ever end its row.
export const SILENT_AFTER = 300

// `now` in epoch seconds.
export const lastSign = (run: SyncRun) => Math.max(run.heartbeat_at ?? 0, run.started_at)
export const runState = (run: SyncRun, now: number): RunState =>
  (run.status === 'running' || run.status === 'pending') && run.ended_at === null && now - lastSign(run) > SILENT_AFTER ? 'silent' : run.status

export const RUN_WORD: Record<RunState, string> = {
  success: 'Success',
  error: 'Failed',
  stalled: 'Stalled',
  cancelled: 'Cancelled',
  running: 'Running',
  pending: 'Pending',
  silent: 'No sign of life',
}
export const RUN_TONE: Record<RunState, Tone> = { success: 'ok', error: 'danger', stalled: 'danger', cancelled: 'neutral', running: 'info', pending: 'neutral', silent: 'unknown' }

// "webhook" is a bucket's notice. Servers before 1.46.0 wrote it for every run outside the schedule ("Sync now" too), so
// its words stay true of both.
const TRIGGER: Partial<Record<string, string>> = { schedule: 'by the schedule', manual: 'by hand', startup: 'when the server started', webhook: 'outside the schedule', retry: 'as a retry' }
// "by the schedule", "as retry 2"
export const triggerText = (run: SyncRun) =>
  run.retry_attempt ? `as retry ${formatInt(run.retry_attempt)}` : (TRIGGER[run.trigger] ?? run.trigger)

const plural = (n: number, one: string) => `${formatInt(n)} ${n === 1 ? one : `${one}s`}`

// The server went away in the middle of it (sync::Event::kServerStopped). It was closed at the next start, at its last sign of life:
// what it did, and for how long, nobody counted.
export const cutShort = (run: SyncRun) => run.status === 'cancelled' && run.stall_reason === 'The server stopped during this run.'

// "42 s", "running for 5 min", "no sign of life since 13:05"
export const lengthText = (run: SyncRun, now: number): string | null => {
  switch (runState(run, now)) {
    case 'silent':
      return `no sign of life since ${sameDay(lastSign(run), now) ? formatTime(lastSign(run)) : formatDateTime(lastSign(run))}`
    case 'running':
      return `for ${formatDuration(Math.max(0, Math.round(now - run.started_at)))} so far`
    default:
      if (cutShort(run)) return null
      return run.duration_seconds === null ? null : run.duration_seconds < 1 ? 'less than a second' : formatDuration(run.duration_seconds)
  }
}

// The server counts what a run did when it ends by itself. Before that, and when a limit stopped it, its zeros aren't "nothing".
export const uncounted = (run: SyncRun) => (run.status === 'stalled' || run.ended_at === null || cutShort(run)) && !run.num_ops_total && !run.bytes_up && !run.bytes_down

// "12 operations, 1.2 GB sent, 3 failed"
export const amountText = (run: SyncRun): string =>
  [
    run.num_ops_total ? plural(run.num_ops_total, 'operation') : uncounted(run) ? null : 'no operations',
    run.bytes_up ? `${formatBytes(run.bytes_up)} sent` : null,
    run.bytes_down ? `${formatBytes(run.bytes_down)} received` : null,
    run.num_failed_ops ? `${formatInt(run.num_failed_ops)} failed` : null,
    run.num_conflicts ? plural(run.num_conflicts, 'conflict') : null,
  ]
    .filter(Boolean)
    .join(', ')

// The limit of requests per run that a run reached (Request guardrails on the same page), which isn't a price budget.
const overLimit = (said: string) => /^S3 (?:multipart upload )?request budget exceeded for (\w+)$/.exec(said)?.[1]
export const stopText = (said: string) => {
  const kind = overLimit(said)
  return kind ? `It reached this vault’s limit of ${kind} requests in one run. The limits are under Request guardrails.` : plainError(said)
}

// Why it ended as it did, in the server's words.
export const reasonOf = (run: SyncRun): string | null => {
  const said = run.error_message || run.stall_reason || run.error_code
  return said ? stopText(said) : null
}

// All of it in a line: what a mark is called for somebody who can't see it.
export const runLabel = (run: SyncRun, now: number): string => [`${RUN_WORD[runState(run, now)]}, ${formatDateTime(run.started_at)}`, lengthText(run, now), amountText(run), reasonOf(run)].filter(Boolean).join(', ')

const sameDay = (a: number, b: number) => new Date(a * 1000).toDateString() === new Date(b * 1000).toDateString()

// Newest first, as they come. A day is named at its oldest mark, which stands at its left, where it has room for the name.
export const dayMarks = (runs: SyncRun[]): Set<number> => {
  const out = new Set<number>()
  let length = 0
  runs.forEach((run, i) => {
    length += 1
    const next = runs[i + 1]
    if (next && sameDay(next.started_at, run.started_at)) return
    if (length > 2) out.add(run.id)
    length = 0
  })
  return out
}

const ORDER: RunState[] = ['success', 'error', 'stalled', 'cancelled', 'silent', 'running', 'pending']
export const tallies = (runs: SyncRun[], now: number): { state: RunState; count: number }[] =>
  ORDER.map(state => ({ state, count: runs.filter(run => runState(run, now) === state).length })).filter(t => t.count)

// ?run=<id> in the address.
export const runIn = (params: Pick<URLSearchParams, 'get'>): number | null => {
  const id = params.get('run')
  return id && /^[1-9]\d{0,15}$/.test(id) ? Number(id) : null
}
