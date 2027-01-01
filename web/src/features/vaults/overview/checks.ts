// What a vault's page looks at, a row each: the worst thing there is to say about it, its state, and why. Severities, findings and
// values are the server's (stats.vault.*, health.findings.list); this only sorts them and puts them in words, the same ones as
// Desktop's page of a vault. Pure: see checks.test.ts.
import { formatBytes, formatDuration, formatInt, formatMoney } from '../../../lib/format.ts'
import { plainError } from '../../../lib/plainError.ts'
import { severityTone } from '../../../lib/tone.ts'
import type { HealthState } from '../../../components/ui/healthState.ts'
import { momentText } from '../../health/findings/when.ts'
import { whyOf } from '../../health/findings/evidence.ts'
import { checkIdOf, type Headline } from '../../health/overview/checks.ts'
import { statusReasons } from '../sync/status.ts'
import type { SyncTrouble } from '../troubles.ts'
import type { ActivityStats, OperationStats, PricingStats, RecoveryStats, RetentionStats, SecurityStats, ShareStats, StorageStats, SyncHealthStats, VaultStatsPayload } from './types.ts'

export const CHECK_IDS = ['sync', 'storage', 'activity', 'protection', 'shares', 'cost'] as const
export type VaultCheckId = (typeof CHECK_IDS)[number]

export const CHECK_NAME: Record<VaultCheckId, string> = {
  sync: 'Sync',
  storage: 'Storage',
  activity: 'Activity',
  protection: 'Protection and recovery',
  shares: 'Share links',
  cost: 'Cost',
}
const PLURAL: VaultCheckId[] = ['protection', 'shares']

// The recorded series of a row's figure, where the server keeps one.
export const CHECK_TREND: Partial<Record<VaultCheckId, string>> = { sync: 'sync_bytes_24h', storage: 'capacity_logical_size', activity: 'activity_mutations_24h' }

// One answer as the page takes it. What this account may not read, and what the server doesn't have, is no error: the page is shown
// without it.
export interface Reading<T> {
  state: 'loading' | 'ready' | 'hidden' | 'failed'
  // null: the server has nothing recorded yet.
  data?: T | null
  error?: string
}

export interface RecoveryMode {
  mode: string
  warnings?: string[]
  backlog?: { failing?: number }
}

export interface Readings {
  base: Reading<VaultStatsPayload>
  storage: Reading<StorageStats>
  retention: Reading<RetentionStats>
  sync: Reading<SyncHealthStats>
  activity: Reading<ActivityStats>
  operations: Reading<OperationStats>
  security: Reading<SecurityStats>
  backup: Reading<RecoveryStats>
  recovery: Reading<RecoveryMode>
  shares: Reading<ShareStats>
  pricing: Reading<PricingStats>
}

export interface Place {
  label: string
  href: string
}
export interface Reason {
  text: string
  // What to try.
  advice?: string
  // Where to do it.
  place?: Place
}

export interface VaultCheckRow {
  id: VaultCheckId
  state: HealthState
  fact: string
  figure: string | null
  reasons: Reason[]
  // A reading it can't do without didn't come.
  failed?: boolean
}

export interface VaultFacts {
  id: number
  hasBucket: boolean
  active: boolean
  quota: number
  // What the vault's own record says of its syncs (troubles.ts), to everybody who may see it; the reason only to some.
  trouble: SyncTrouble | null
}

const n = (v: number | null | undefined) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
const count = (v: number, one: string, many = `${one}s`) => `${formatInt(v)} ${v === 1 ? one : many}`
const upper = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)
const moment = (v: number | string | null | undefined) => {
  const at = Number(v)
  return Number.isFinite(at) && at > 0 ? momentText(at) : null
}
const UNEXPLAINED = 'The server marked it, without saying why'

// A status word of the server as a state.
export const stateOf = (status: string | null | undefined): HealthState => {
  const tone = severityTone(status)
  return tone === 'danger' ? 'critical' : tone === 'warn' ? 'warning' : tone === 'ok' || tone === 'info' ? 'healthy' : 'unknown'
}
const RANK: Record<HealthState, number> = { critical: 4, warning: 3, unknown: 2, healthy: 1, idle: 0 }
const worse = (a: HealthState, b: HealthState) => (RANK[b] > RANK[a] ? b : a)
export const isWrong = (state: HealthState) => state === 'critical' || state === 'warning'

// A row without anything to read: not there yet (undefined), not for this account (null), or what there is to say instead.
const without = (id: VaultCheckId, readings: Reading<unknown>[], nothing: string): VaultCheckRow | null | undefined => {
  if (readings.some(r => r.state === 'loading')) return undefined
  const failed = readings.find(r => r.state === 'failed')
  if (failed) return { id, state: 'unknown', fact: 'The server couldn’t say', figure: null, reasons: [{ text: upper(failed.error ?? 'It gave no answer.') }], failed: true }
  return readings.some(r => r.state === 'ready') ? { id, state: 'idle', fact: nothing, figure: null, reasons: [] } : null
}

// --- sync

const syncReasons = (s: SyncHealthStats, id: number): Reason[] => {
  const settings = { label: 'Sync settings', href: `/vaults/${id}/sync` }
  const reasons = statusReasons(s)
  const next = { advice: 'The next run tries again by itself. If it keeps failing, check the bucket and its credential.', place: settings }
  if (s.overall_status === 'diverged') return [{ text: 'The vault and its bucket don’t hold the same files.', advice: 'The sync page lists what is missing where.', place: { label: 'Sync page', href: settings.href } }]
  if (s.overall_status === 'error' && !reasons.length) return [{ text: 'The last run failed.', ...next }]
  const over = s.latest_event?.status === 'success'
  return reasons.map((text, i): Reason => {
    if (s.overall_status === 'warning') {
      if (i === 0 && n(s.conflict_count_open)) return { text, advice: 'Nothing is overwritten until you choose which version to keep.', place: { label: 'Conflicts', href: '/sync-conflicts' } }
      return text.includes('Request guardrails') ? { text, place: settings } : { text }
    }
    return i === 0 && !over ? { text, ...(text.includes('Request guardrails') ? { place: settings } : next) } : { text }
  })
}

// The syncs of a vault, as far as its record tells it where its statistics say less, or aren't for this account.
const troubled = (row: VaultCheckRow | null | undefined, trouble: SyncTrouble | null): VaultCheckRow | null | undefined => {
  if (!trouble || row === undefined) return row
  const state: HealthState = trouble.tone === 'danger' ? 'critical' : 'warning'
  if (row && isWrong(row.state)) return { ...row, state: worse(row.state, state) }
  const fact = trouble.why ?? trouble.word
  return { id: 'sync', fact, state, figure: row?.figure ?? trouble.since, reasons: [{ text: fact }, ...(row?.reasons ?? [])] }
}

const syncStats = (vault: VaultFacts, { sync }: Readings): VaultCheckRow | null | undefined => {
  const s = sync.data
  // It has runs all the same, which look after its files here: if they fail, that is said.
  if (!vault.hasBucket && !(s && isWrong(stateOf(s.overall_status)))) return { id: 'sync', state: 'idle', fact: 'No bucket. Its files are on this server only', figure: null, reasons: [] }
  if (!s) return without('sync', [sync], 'No run is on record yet')
  const figure = vault.hasBucket ? `${formatBytes(n(s.bytes_up_24h) + n(s.bytes_down_24h))} in 24 hours` : null
  const state = stateOf(s.overall_status)
  if (isWrong(state)) {
    const reasons = syncReasons(s, vault.id)
    return { id: 'sync', state, fact: reasons[0]?.text ?? UNEXPLAINED, figure, reasons }
  }
  const last = moment(s.last_success_at)
  if (s.sync_enabled === false) return { id: 'sync', state: 'idle', fact: 'Sync is off', figure: last && `Last success ${last}`, reasons: [] }
  const limit: Reason[] = s.s3_budget_unlimited_legacy || !s.s3_budget_warning ? [] : [{ text: s.s3_budget_warning, place: { label: 'Sync settings', href: `/vaults/${vault.id}/sync` } }]
  const now = s.overall_status === 'syncing' || s.current_state === 'running' ? 'Syncing now' : null
  if (!last) return { id: 'sync', state: state === 'unknown' ? 'idle' : state, fact: now ?? 'No run is on record yet', figure, reasons: limit }
  return { id: 'sync', state, fact: now ?? `Last success ${last}`, figure, reasons: limit }
}

const sync = (vault: VaultFacts, readings: Readings) => troubled(syncStats(vault, readings), vault.trouble)

// --- storage: the disk or the bucket behind it, what it holds and what of it waits to be cleaned up

const storageReasons = (b: StorageStats, id: number): Reason[] => {
  const settings = `/vaults/${id}/settings`
  const said = plainError(b.last_provider_error ?? '')
  const short = b.min_free_space_ok === false
  const quota = n(b.quota_bytes)
  const reasons: (Reason | false)[] = [
    !!said && { text: upper(said), place: { label: 'Storage settings', href: `${settings}#remote-storage` } },
    !said && b.backend_status === 'error' && { text: 'Its storage isn’t running on the server.' },
    short && quota > 0 && { text: `Its quota of ${formatBytes(quota)} is as good as used up.`, advice: 'Remove files, or change the quota in the vault’s settings.', place: { label: 'Vault settings', href: settings } },
    short && quota <= 0 && { text: b.free_space_bytes == null ? 'Free space is below the minimum.' : `${formatBytes(b.free_space_bytes)} free on its disk, below the minimum.`, advice: 'Free some space on the server’s disk.' },
    b.type === 's3' && !b.bucket && { text: 'No bucket is set.', place: { label: 'Storage settings', href: `${settings}#remote-storage` } },
  ]
  return reasons.filter(r => r !== false)
}

const cleanupReasons = (r: RetentionStats): Reason[] => {
  const late: [number | null | undefined, string, string?][] = [
    [r.trashed_files_past_retention_count, 'file in the trash is past its time', 'files in the trash are past their time'],
    [r.cache_entries_expired, 'cached file is past its time', 'cached files are past their time'],
    [r.sync_events_past_retention_count, 'entry of the sync history is past its time', 'entries of the sync history are past their time'],
    [r.audit_log_entries_past_retention_count, 'entry of the audit trail is past its time', 'entries of the audit trail are past their time'],
  ]
  return late.filter(([v]) => n(v) > 0).map(([v, one, many]) => ({ text: `${count(n(v), one, many)}.`, advice: 'The server removes them with its next clean-up.' }))
}

const storage = (vault: VaultFacts, r: Readings): VaultCheckRow | null | undefined => {
  const c = r.base.data?.capacity
  const b = r.storage.data
  if (!c && !b) return without('storage', [r.base, r.storage], 'Not measured yet')
  // Its state is the backend's and the clean-up's: unsettled until both answered.
  if (r.storage.state === 'loading' || r.retention.state === 'loading' || r.base.state === 'loading') return undefined
  const off = b?.active === false && b.backend_status !== 'error'
  const own: HealthState = r.storage.state === 'failed' ? 'unknown' : !b ? 'healthy' : off ? 'idle' : stateOf(b.backend_status)
  const cleanup = r.retention.data ? stateOf(r.retention.data.cleanup_status) : 'healthy'
  const late = r.retention.data && isWrong(cleanup) ? cleanupReasons(r.retention.data) : []
  const used = c?.logical_size ?? b?.vault_size_bytes
  const figure = used == null ? null : formatBytes(used)
  const state = isWrong(cleanup) ? worse(own, cleanup) : own
  if (isWrong(state)) {
    const reasons = [...(b && isWrong(own) ? storageReasons(b, vault.id) : []), ...late]
    return { id: 'storage', state, fact: reasons[0]?.text ?? (isWrong(own) ? UNEXPLAINED : 'Cleaning up is behind'), figure, reasons }
  }
  const quota = vault.quota || n(b?.quota_bytes)
  const fact =
    off ? 'The vault is inactive'
    : c?.file_count === 0 ? 'No files yet'
    : quota > 0 && used != null ? `${formatInt(Math.round((used / quota) * 100))}% of its ${formatBytes(quota)} quota`
    : c?.file_count != null ? [count(c.file_count, 'file'), c.directory_count == null ? null : count(c.directory_count, 'folder')].filter(Boolean).join(' in ')
    : 'No quota'
  return { id: 'storage', state, fact, figure, reasons: r.storage.state === 'failed' ? [{ text: upper(r.storage.error ?? '') }] : [], failed: r.storage.state === 'failed' }
}

// --- activity: what people changed, and the operations that do it

const activity = (_: VaultFacts, r: Readings): VaultCheckRow | null | undefined => {
  const a = r.activity.data
  const o = r.operations.data
  if (r.activity.state === 'loading' || r.operations.state === 'loading') return undefined
  if (!a && !o) return without('activity', [r.activity, r.operations], 'Nothing recorded yet')
  const kinds: [number, string, string?][] = [[n(a?.uploads_24h), 'upload'], [n(a?.deletes_24h), 'delete'], [n(a?.moves_24h), 'move'], [n(a?.renames_24h), 'rename'], [n(a?.restores_24h), 'restore'], [n(a?.copies_24h), 'copy', 'copies']]
  const changes = kinds.reduce((sum, [k]) => sum + k, 0)
  const figure = a ? `${count(changes, 'change')} in 24 hours` : null
  const queue = o ? stateOf(o.overall_status) : 'healthy'
  if (o && isWrong(queue)) {
    const failed = n(o.failed_operations_24h) + n(o.failed_share_uploads_24h)
    const stuck = n(o.stalled_operations) + n(o.stalled_share_uploads)
    const last = o.recent_operation_errors?.find(e => e.error)?.error
    const reasons: Reason[] = []
    if (stuck) reasons.push({ text: `${count(stuck, 'operation')} ${stuck === 1 ? 'has' : 'have'} not moved for ${o.stale_threshold_seconds ? formatDuration(o.stale_threshold_seconds) : 'a while'}.` })
    if (failed) reasons.push({ text: `${count(failed, 'operation')} failed in 24 hours.`, advice: last ? `The latest: ${plainError(last)}` : undefined })
    return { id: 'activity', state: queue, fact: reasons[0]?.text ?? UNEXPLAINED, figure, reasons }
  }
  const running = n(o?.in_progress_operations) + n(o?.pending_operations)
  if (!a) return { id: 'activity', state: running ? 'healthy' : 'idle', fact: running ? `${count(running, 'operation')} under way` : 'Nothing is running', figure, reasons: [] }
  if (!changes) {
    const last = moment(a.last_activity_at)
    return { id: 'activity', state: 'idle', fact: last ? `Last activity ${last}` : 'Nothing recorded yet', figure, reasons: [] }
  }
  // The two there were most of: the details have them all.
  const said = kinds.filter(([k]) => k > 0).sort((x, y) => y[0] - x[0]).slice(0, 2)
  return { id: 'activity', state: 'healthy', fact: said.map(([k, one, many]) => count(k, one, many)).join(', '), figure, reasons: [] }
}

// --- protection and recovery

const MODE: Record<string, string> = { off: 'Recovery off', local_snapshots: 'Local snapshots', provider_versioning: 'Versions in the bucket' }

const protection = (vault: VaultFacts, r: Readings): VaultCheckRow | null | undefined => {
  const s = r.security.data
  const b = r.backup.data
  const m = r.recovery.data
  const all = [r.security, r.backup, r.recovery]
  if (all.some(x => x.state === 'loading')) return undefined
  if (!s && !b && !m) return without('protection', all, 'Not measured yet')
  const shares = { label: 'Share links', href: `/vaults/${vault.id}/shares` }
  const recovery = { label: 'Recovery settings', href: `/vaults/${vault.id}/settings#recovery` }
  const found: [HealthState, Reason][] = []
  if (s && isWrong(stateOf(s.overall_status))) {
    const state = stateOf(s.overall_status)
    const [unknown, old, denied, limited] = [s.files_unknown_key_version, s.files_legacy_key_version, s.unauthorized_access_attempts_24h, s.rate_limited_attempts_24h].map(n)
    if (unknown) found.push([state, { text: `${count(unknown, 'file')} ${unknown === 1 ? 'has' : 'have'} no key version on record.` }])
    if (denied) found.push([state, { text: `Share links refused ${count(denied, 'request')} in 24 hours.`, advice: s.last_denied_access_reason ? `The last refusal: ${s.last_denied_access_reason}` : undefined, place: shares }])
    if (limited) found.push([state, { text: `Share links throttled ${count(limited, 'request')} in 24 hours.`, place: shares }])
    if (old) found.push([state, { text: `${count(old, 'file')} still ${old === 1 ? 'uses' : 'use'} an older key.`, advice: 'They stay readable while that key is kept.' }])
    if (!unknown && !denied && !limited && !old) found.push([state, { text: UNEXPLAINED }])
  }
  const backup = b?.backup_policy_present === false ? 'unknown' : stateOf(b?.recovery_readiness)
  if (b && isWrong(backup))
    found.push([backup, b.last_error ? { text: `The last backup failed: ${plainError(b.last_error)}`, place: recovery } : { text: n(b.missed_backup_count_estimate) ? `${count(n(b.missed_backup_count_estimate), 'backup')} missed.` : 'The last backup is older than it should be.', place: recovery }])
  for (const text of m?.warnings ?? []) found.push(['warning', { text, place: recovery }])
  if (n(m?.backlog?.failing)) found.push(['warning', { text: `${count(n(m?.backlog?.failing), 'version')} can’t be written to the recovery store.`, place: recovery }])
  const figure = m ? (MODE[m.mode] ?? null) : null
  if (found.length) {
    const sorted = [...found].sort((x, y) => RANK[y[0]] - RANK[x[0]])
    return { id: 'protection', state: sorted[0][0], fact: sorted[0][1].text, figure, reasons: sorted.map(([, reason]) => reason) }
  }
  // Its security isn't for this account to read: the row is about the rest, and doesn't call the files protected.
  if (r.security.state === 'hidden') return { id: 'protection', state: m && m.mode !== 'off' ? 'healthy' : 'idle', fact: figure ?? 'Nothing is wrong with its backups', figure: null, reasons: [] }
  const empty = s?.file_count === 0
  const known = s ? stateOf(s.overall_status) !== 'unknown' || empty : r.security.state !== 'failed'
  const fact =
    s?.encryption_status === 'encrypted' ? 'Encrypted'
    : empty ? 'Nothing to encrypt yet'
    : 'The server doesn’t say how its files are encrypted'
  return { id: 'protection', state: known ? 'healthy' : 'unknown', fact, figure, reasons: r.security.state === 'failed' ? [{ text: upper(r.security.error ?? '') }] : [], failed: r.security.state === 'failed' }
}

// --- share links and cost

const shares = (_: VaultFacts, { shares }: Readings): VaultCheckRow | null | undefined => {
  const s = shares.data
  if (!s) return without('shares', [shares], 'No active links')
  if (!n(s.active_links)) return { id: 'shares', state: 'idle', fact: 'No active links', figure: null, reasons: [] }
  return {
    id: 'shares',
    state: 'healthy',
    fact: count(n(s.active_links), 'active link') + (n(s.public_links) ? `, ${formatInt(s.public_links)} public` : ''),
    figure: `${count(n(s.downloads_24h), 'download')} in 24 hours`,
    reasons: [],
  }
}

// Only where the server gives a price, or a budget applies.
const cost = (vault: VaultFacts, { pricing }: Readings): VaultCheckRow | null | undefined => {
  const p = pricing.data
  if (!p) return pricing.state === 'loading' ? undefined : null
  const currency = p.currency || 'USD'
  const money = (v: string | number | null | undefined) => (v === null || v === undefined || v === '' ? null : formatMoney(v, currency))
  const spent = money(p.current_monthly_spend)
  const place = { label: 'Cost control', href: `/cost?vault=${vault.id}` }
  const [blocked, critical, warning] = [p.blocked_syncs_24h, p.critical_notifications, p.warning_notifications].map(n)
  const found: [HealthState, Reason][] = []
  if (blocked) found.push(['critical', { text: `Budgets blocked ${count(blocked, 'sync')} in the last 24 hours.`, place }])
  if (critical) found.push(['critical', { text: `${count(critical, 'critical budget alert')} ${critical === 1 ? 'waits' : 'wait'} to be acknowledged.`, place }])
  if (warning) found.push(['warning', { text: `${count(warning, 'budget warning')} ${warning === 1 ? 'waits' : 'wait'} to be acknowledged.`, place }])
  if (found.length) return { id: 'cost', state: found[0][0], fact: found[0][1].text, figure: spent && `${spent} this month`, reasons: found.map(([, r]) => r) }
  const projected = money(p.projected_monthly_spend)
  if (spent) return { id: 'cost', state: 'healthy', fact: `${spent} spent this month`, figure: projected && `${projected} projected`, reasons: [] }
  return n(p.active_policies) ? { id: 'cost', state: 'healthy', fact: 'Within budget', figure: count(n(p.active_policies), 'budget'), reasons: [] } : null
}

const MAKE: Record<VaultCheckId, (vault: VaultFacts, readings: Readings) => VaultCheckRow | null | undefined> = { sync, storage, activity, protection, shares, cost }

// --- what Health found about it

export interface AboutFinding {
  class: string
  card_id: string
  severity: string
  state: string
  message: string
  class_title?: string
  title_here?: string
}

// The findings that name this vault. One about several says "2 vaults fail to sync": here it says what it says of this one, and "A vault
// keeps failing to sync" is "This vault". A silence still has the title of its class, as it covers every vault.
export const aboutVault = <F extends AboutFinding>(findings: F[], id: number): F[] =>
  findings.flatMap(f => {
    const { subjects } = whyOf(f)
    const mine = subjects.find(s => s.kind === 'vault' && s.id === String(id))
    if (!mine) return []
    return [{ ...f, title_here: f.class_title?.replace(/^A vault/, 'This vault'), message: subjects.length > 1 && mine.detail ? upper(mine.detail) : f.message }]
  })

const ROW: Partial<Record<string, VaultCheckId>> = { sync: 'sync', storage: 'storage', filesystem: 'storage', operations: 'activity', cost: 'cost' }
export const rowOf = (finding: Pick<AboutFinding, 'class' | 'card_id'>): VaultCheckId | null => ROW[checkIdOf(finding) ?? ''] ?? null

// --- all of it

export interface VaultRows {
  // Every row there is a place for; undefined: not known yet.
  rows: { id: VaultCheckId; row: VaultCheckRow | undefined }[]
  // Nothing of it is for this account.
  refused: boolean
}

export const vaultRows = (vault: VaultFacts, readings: Readings, findings: AboutFinding[]): VaultRows => {
  const rows = CHECK_IDS.flatMap((id): VaultRows['rows'] => {
    const row = MAKE[id](vault, readings)
    if (row === null) return []
    if (!row) return [{ id, row }]
    // A row is no better than what Health found about it.
    const found = findings.filter(f => rowOf(f) === id).sort((a, b) => Number(b.severity === 'error') - Number(a.severity === 'error'))[0]
    const state: HealthState = !found ? row.state : found.severity === 'error' ? 'critical' : worse(row.state, 'warning')
    return [{ id, row: found && !isWrong(row.state) ? { ...row, state, fact: found.message, reasons: [{ text: found.message }, ...row.reasons] } : { ...row, state } }]
  })
  const all = Object.values(readings) as Reading<unknown>[]
  return { rows, refused: !vault.trouble && all.every(r => r.state === 'hidden') }
}

// The one line that answers. Each thing counts once: a finding, or a row whose own reading says so and that no finding speaks for.
export const vaultHeadline = (vault: VaultFacts, rows: VaultCheckRow[], findings: AboutFinding[]): Headline => {
  const fresh = findings.filter(f => f.state === 'active')
  const spoken = new Set(findings.map(rowOf))
  const marked = rows.filter(r => isWrong(r.state) && !spoken.has(r.id))
  const things = fresh.length + marked.length
  if (things) {
    const state = fresh.some(f => f.severity === 'error') || marked.some(r => r.state === 'critical') ? 'critical' : 'warning'
    const id = things === 1 ? (marked[0]?.id ?? rowOf(fresh[0])) : null
    return {
      state,
      title: id ? `${CHECK_NAME[id]} ${PLURAL.includes(id) ? 'need' : 'needs'} attention` : things === 1 ? '1 thing needs attention' : `${formatInt(things)} things need attention`,
      // What a finding says stands right below.
      detail: marked.length === 1 && things === 1 ? marked[0].fact : null,
    }
  }
  if (!vault.active) return { state: 'idle', title: 'This vault is inactive', detail: null }
  if (findings.length) {
    const seen = findings.filter(f => f.state === 'acknowledged').length
    return { state: findings.some(f => f.severity === 'error') ? 'critical' : 'warning', title: 'Nothing new', detail: seen ? `${count(seen, 'problem')} still open, already seen` : `${formatInt(findings.length)} silenced, still open` }
  }
  const unknown = rows.filter(r => r.state === 'unknown').length
  if (unknown) return { state: 'unknown', title: unknown === rows.length ? 'Nothing is known about this vault yet' : `${count(unknown, 'check')} can’t report`, detail: unknown === rows.length ? null : 'The others found nothing wrong' }
  return { state: 'healthy', title: 'All is well', detail: null }
}
