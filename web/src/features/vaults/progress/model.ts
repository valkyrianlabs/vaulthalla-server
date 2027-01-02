// Live sync progress and parity in the console (design/sync/progress.md; ws sync.progress.* and sync.parity.*): what a
// running round, a file in flight, a time left and a copy read as. The server owns every number; nothing here guesses
// one it left out. Pure: see model.test.ts.
import type { WsModels } from '@/util/generated/wsContract'
import type { Tone } from '../../../lib/tone.ts'
import { formatBytes, formatDate, formatInt, formatRelative, formatTime } from '../../../lib/format.ts'
import { plainError } from '../../../lib/plainError.ts'
import { stopText } from '../sync/runs/stopText.ts'

export type VaultProgress = WsModels['SyncVaultProgress']
export type RemoteProgress = WsModels['SyncRemoteProgress']
export type SyncPass = WsModels['SyncPass']
export type SyncFile = WsModels['SyncFile']
export type SyncTimeLeft = WsModels['SyncTimeLeft']
export type VaultParity = WsModels['SyncVaultParity']
export type RemoteParity = WsModels['SyncRemoteParity']
export type MissingFile = WsModels['SyncMissingPage']['files'][number]

// meta.hello capability for all of it. An older server is asked nothing, and nothing of it is shown.
export const PROGRESS_CAPABILITY = 'sync.progress'

const plural = (n: number, one: string, many = `${one}s`) => `${formatInt(n)} ${n === 1 ? one : many}`
export const files = (n: number) => plural(n, 'file')
export const fileName = (path: string) => path.split('/').filter(Boolean).pop() ?? path

// ---- several vaults ------------------------------------------------------------------------------------------------------

export const byName = (vaults: VaultProgress[]) => [...vaults].sort((a, b) => a.vault_name.localeCompare(b.vault_name) || a.vault_id - b.vault_id)

export interface VaultRound {
  vault: VaultProgress
  remote: RemoteProgress
  pass: SyncPass
}

// The rounds that have something to say: those that run, then the last ones that left files behind until a later one
// takes them up.
export const vaultRounds = (vaults: VaultProgress[]): VaultRound[] => {
  const running: VaultRound[] = []
  const ended: VaultRound[] = []
  for (const vault of vaults)
    for (const remote of vault.remotes) {
      if (showsRound(remote.running)) running.push({ vault, remote, pass: remote.running })
      else if (remote.last?.failed.files) ended.push({ vault, remote, pass: remote.last })
    }
  return [...running, ...ended]
}

// Of the rounds that ran a moment ago, those that are over and left no failed file behind: their last round is that very one. However
// they ended: one that somebody cancelled says so as well.
export const finishedRounds = (ran: VaultRound[], vaults: VaultProgress[]): VaultRound[] =>
  ran.flatMap(({ vault: { vault_id }, remote: { remote_id }, pass: { run } }) => {
    const vault = vaults.find(v => v.vault_id === vault_id)
    const remote = vault?.remotes.find(r => r.remote_id === remote_id)
    const pass = remote?.last
    return vault && remote && pass && !showsRound(remote.running) && pass.run === run && !pass.failed.files ? [{ vault, remote, pass }] : []
  })

export const overviewText = (vaults: VaultProgress[]): string => {
  const rounds = vaultRounds(vaults)
  const running = new Set(rounds.filter(r => r.pass === r.remote.running).map(r => r.vault.vault_id)).size
  if (running) return running === 1 ? 'One vault is syncing.' : `${formatInt(running)} vaults are syncing.`
  if (rounds.length) return 'Some files could not be sent. They go again in the next round.'
  const ends = vaults.map(v => v.remotes.filter(lastFailure).map(r => r.last!.status)).filter(e => e.length)
  if (!ends.length) return 'Nothing is being sent right now.'
  const how = [ends.some(e => e.includes('error')) ? 'failed' : null, ends.some(e => e.includes('stalled')) ? 'stopped early' : null].filter(Boolean).join(' or ')
  return `The last round of ${ends.length === 1 ? 'one vault' : `${formatInt(ends.length)} vaults`} ${how}.`
}

// ---- a running round -----------------------------------------------------------------------------------------------------

// Worth a card of its own: it has something to move or to delete. A round that only compares passes in silence.
export const showsRound = (pass: SyncPass | null): pass is SyncPass => !!pass && pass.total.files + pass.removals > 0

const share = (part: number, whole: number) => (whole > 0 ? Math.min(100, Math.max(0, (part / whole) * 100)) : 0)

// Of what the round moves, by bytes (by files when all of them are empty). 100 is only for a round that is over:
// the last part of the last file is not sent yet at 99.9.
export const roundPercent = (pass: SyncPass) => {
  const at =
    pass.total.bytes > 0 ? share(pass.bytes_moved, pass.total.bytes)
    : pass.total.files > 0 ? share(pass.done.files, pass.total.files)
    : share(pass.removals_done, pass.removals)
  return pass.status === 'running' ? Math.min(at, 99.9) : at
}

// The bar's two parts: files that are complete, and what moved of the files in flight.
export const roundBar = (pass: SyncPass) => {
  const whole = roundPercent(pass)
  const done = pass.total.bytes > 0 ? Math.min(share(pass.done.bytes, pass.total.bytes), whole) : whole
  return { done, moving: whole - done }
}

export const wholePercent = (value: number) => `${Math.floor(value)}%`

// A file that isn't on this server is fetched from another bucket first: half its way each.
export const filePercent = (file: SyncFile) =>
  file.bytes_fetched === null ?
    share(file.bytes_done, file.bytes)
  : (share(file.bytes_fetched, file.bytes) + share(file.bytes_done, file.bytes)) / 2

// Files are on their way for more than a minute and nothing of them arrived in the last half: a connection that is gone,
// or a provider that doesn't answer. `now`: the server's clock, as every time in the answer.
export const isStuck = (pass: SyncPass, now: number) =>
  pass.status === 'running' &&
  pass.bytes_per_second === null &&
  pass.active.length > 0 &&
  pass.active.every(f => f.started_at !== null && now - f.started_at > 60)

export const roundState = (pass: SyncPass, now: number): { label: string; tone: Tone; pulse: boolean } => {
  if (isStuck(pass, now)) return { label: 'Nothing is moving', tone: 'warn', pulse: false }
  if (pass.active.some(f => f.state === 'retrying')) return { label: 'Retrying a part', tone: 'warn', pulse: true }
  if (pass.phase === 'finishing') return { label: 'Finishing', tone: 'accent', pulse: true }
  if (pass.phase === 'preparing' || pass.phase === 'comparing') return { label: 'Comparing', tone: 'accent', pulse: true }
  return { label: 'Syncing', tone: 'accent', pulse: true }
}

// ---- time ----------------------------------------------------------------------------------------------------------------

// A length of time as one would say it: no more precise than it can be known.
export const roughly = (seconds: number): string => {
  if (seconds < 60) return 'less than a minute'
  const minutes = Math.round(seconds / 60)
  if (minutes < 60) return `${minutes < 10 ? minutes : Math.round(minutes / 5) * 5} min`
  const tens = Math.round(minutes / 10) * 10
  const hours = Math.floor(tens / 60)
  if (hours < 10) return `${hours} h${tens % 60 ? ` ${tens % 60} min` : ''}`
  const whole = Math.round(minutes / 60)
  return whole < 48 ? `${whole} h` : `${Math.round(whole / 24)} days`
}

export const timeLeft = (left: SyncTimeLeft | null): string | null => {
  if (!left) return null
  const low = roughly(left.low_seconds)
  const high = roughly(left.high_seconds)
  if (low === high) return left.high_seconds < 60 ? `${high} left` : `about ${high} left`
  if (left.low_seconds < 60) return `up to ${high} left`
  // "40 to 50 min", but "50 min to 1 h 10 min".
  const unit = / min$/
  const both = unit.test(low) && unit.test(high) && !low.includes('h') && !high.includes('h')
  return `${both ? low.replace(unit, '') : low} to ${high} left`
}

// Why the time left is what it is, when the end runs slower than now.
export const aloneText = (pass: SyncPass): string | null => {
  const alone = pass.time_left?.alone
  if (!alone) return null
  const speed = `${formatBytes(alone.bytes_per_second)}/s`
  if (pass.waiting.files === 0 && pass.active.length + pass.active_hidden <= alone.files)
    return alone.files === 1 ? `One file is left. A single upload runs at about ${speed} here.` : `Only ${files(alone.files)} are left, at about ${speed} together.`
  return alone.files === 1 ?
      `The last large file goes alone, at about ${speed}, so the end is slower than now.`
    : `The last ${formatInt(alone.files)} large files go at about ${speed} together, so the end is slower than now.`
}

// Seconds until `at` on the server's clock. `skew`: the server's clock minus this one's, in seconds.
export const secondsUntil = (at: number, skew: number, now = Date.now()) => Math.max(0, Math.round(at - skew - now / 1000))

const soon = (seconds: number) => (seconds < 90 ? `in ${Math.max(1, seconds)} s` : `in ${roughly(seconds)}`)

export const retryText = (file: SyncFile, skew: number, now = Date.now()): string | null => {
  const r = file.retry
  if (!r) return null
  const why = r.cause === 'connection' ? 'The connection dropped' : 'The provider asked to slow down'
  const wait = secondsUntil(r.next_try_at, skew, now)
  return `${why} at part ${formatInt(r.part)} of ${formatInt(r.parts)}. ${wait > 0 ? `That part goes again ${soon(wait)}` : 'That part goes again now'} (retry ${r.attempt} of ${r.attempts}); the parts before it are kept.`
}

export const nextText = (next: RemoteProgress['next'], state: string, skew: number, now = Date.now()): string => {
  if (next.state === 'scheduled' && next.due_at !== null) {
    const wait = secondsUntil(next.due_at, skew, now)
    return wait > 0 ? `Next round ${soon(wait)}` : 'Next round starts now'
  }
  if (next.state === 'after_running' && next.after_seconds !== null) return `Next round ${roughly(next.after_seconds)} after this one`
  if (next.state === 'starting') return 'Next round waits for a free place'
  return state === 'paused' ? 'Paused' : 'Sync is off'
}

// ---- the copies ----------------------------------------------------------------------------------------------------------

// Never 100 while something is missing.
export const heldPercent = (copy: RemoteParity) => {
  const at = copy.all.bytes > 0 ? share(copy.held.bytes, copy.all.bytes) : share(copy.held.files, copy.all.files)
  if (copy.all.files === 0) return 100
  return copy.held.files < copy.all.files ? Math.min(at, 99.9) : 100
}

export const lacking = (copy: RemoteParity) => copy.all.files - copy.held.files

// The bar's parts: what the provider vouches for, and what only this server's records say.
export const heldBar = (copy: RemoteParity) => {
  const whole = heldPercent(copy)
  const known = copy.held.files > 0 ? copy.proof.records.files / copy.held.files : 0
  const records = copy.held.bytes > 0 ? copy.proof.records.bytes / copy.held.bytes : known
  return { confirmed: whole * (1 - records), records: whole * records }
}

const day = (at: number, now: number) => {
  const then = new Date(at * 1000)
  return then.toDateString() === new Date(now).toDateString() ? `today, ${formatTime(at)}` : formatDate(at)
}

// What says that the files are there, strongest first. "Our records say so" is never dressed up as the provider's word.
export const evidence = (copy: RemoteParity, now = Date.now()): string[] => {
  const { listed, checksum, records } = copy.proof
  const all = (n: number) => (n === copy.held.files ? (n === 1 ? 'the file' : `all ${formatInt(n)}`) : files(n))
  const out: string[] = []
  if (listed.files) out.push(`In the provider’s own list${copy.listed_at ? ` of ${day(copy.listed_at, now)}` : ''}: ${all(listed.files)}.`)
  if (checksum.files) out.push(`Upload confirmed by the provider’s checksum: ${all(checksum.files)}.`)
  if (records.files) out.push(`Known only from this server’s records: ${all(records.files)}.`)
  return out
}

export const lastFullSync = (copy: RemoteParity, now = Date.now()) =>
  copy.last_success_at === null ? 'No full sync yet' : `Last full sync ${formatRelative(copy.last_success_at, '', now)}`

// Why the last round failed as a whole, or stopped before its end (at a limit, or as the bucket isn't the one the vault knew). One that left files behind tells them by name (vaultRounds).
export const lastFailure = (remote: RemoteProgress | undefined): string | null => {
  const last = remote?.last
  if (!last || showsRound(remote.running) || (last.status !== 'error' && last.status !== 'stalled') || last.failed.files) return null
  if (last.status === 'stalled') return last.reason ? `The last round stopped early: ${stopText(last.reason)}` : 'The last round stopped early.'
  return last.reason ? `The last round failed: ${plainError(last.reason)}` : 'The last round failed.'
}

// What somebody else did in the bucket, and what became of it.
export const undone = (copy: RemoteParity): string | null => {
  const c = copy.bucket_changes
  if (!c) return null
  const did = [
    c.followed ? `${plural(c.followed, 'change')} taken over` : null,
    c.put_back ? `${files(c.put_back)} put back` : null,
  ].filter(Boolean)
  return did.length ? `Changed in the bucket directly in the last ${c.days} days: ${did.join(', ')}.` : null
}

export type MissingReason = RemoteParity['missing'][number]['reason']

// `needs`: somebody has to do something; the others come right by themselves.
export const REASONS: Record<MissingReason, { label: string; needs: boolean }> = {
  lost: { label: 'in no copy at all', needs: true },
  conflict: { label: 'waiting for a decision (conflict)', needs: true },
  failed: { label: 'failed, tried again next round', needs: false },
  unavailable: { label: 'only in a bucket that can’t be read now', needs: true },
  archived: { label: 'only in an archive, not restored', needs: true },
  sending: { label: 'on the way now', needs: false },
  waiting: { label: 'waiting to be sent', needs: false },
  incoming: { label: 'newer in the bucket', needs: false },
  in_use: { label: 'being written, sent afterwards', needs: false },
}

export const reasonLabel = (reason: string) => REASONS[reason as MissingReason]?.label ?? reason.replace(/_/g, ' ')
export const reasonTone = (reason: string): Tone =>
  reason === 'failed' || reason === 'lost' ? 'danger' : REASONS[reason as MissingReason]?.needs ? 'warn' : 'neutral'

// ---- the sidebar's sign ---------------------------------------------------------------------------------------------------

export interface SyncSign {
  // `trouble`: a file failed and waits for the next round, or a running round is stuck.
  kind: 'moving' | 'trouble'
  // How far all running rounds are together; null when none runs.
  percent: number | null
}

// The sign for all of it; null while nothing moves and nothing is left behind.
export const syncSign = (answer: ProgressAnswer): SyncSign | null => {
  const remotes = answer.vaults.flatMap(v => v.remotes)
  const rounds = remotes.map(r => r.running).filter(showsRound)
  const left = remotes.some(r => !showsRound(r.running) && !!r.last?.failed.files)
  if (!rounds.length) return left ? { kind: 'trouble', percent: null } : null
  const total = rounds.reduce((sum, r) => sum + r.total.bytes, 0)
  const at = total > 0 ? share(rounds.reduce((sum, r) => sum + r.bytes_moved, 0), total) : roundPercent(rounds[0])
  const trouble = left || rounds.some(r => r.failed.files > 0 || isStuck(r, answer.now))
  return { kind: trouble ? 'trouble' : 'moving', percent: Math.min(99, Math.floor(at)) }
}

export const signText = (sign: SyncSign) =>
  [sign.kind === 'trouble' ? 'a sync needs a look' : 'syncing', sign.percent === null ? null : `${sign.percent}%`].filter(Boolean).join(', ')

// ---- the push ------------------------------------------------------------------------------------------------------------

export interface ProgressAnswer {
  now: number
  vaults: VaultProgress[]
}

// The answer after a sync.progress.changed event, which carries all there is to show of its vault, or ends it for this
// account. null: not such an event.
export const withEvent = (answer: ProgressAnswer | undefined, data: Record<string, unknown>): ProgressAnswer | null => {
  const vaults = answer?.vaults ?? []
  if (data.subscribed === false && typeof data.vault_id === 'number')
    return { now: answer?.now ?? 0, vaults: vaults.filter(v => v.vault_id !== data.vault_id) }
  const vault = data.vault as VaultProgress | undefined
  if (!vault || typeof vault !== 'object' || typeof vault.vault_id !== 'number' || typeof data.now !== 'number') return null
  const known = vaults.some(v => v.vault_id === vault.vault_id)
  return { now: data.now, vaults: known ? vaults.map(v => (v.vault_id === vault.vault_id ? vault : v)) : [...vaults, vault] }
}
