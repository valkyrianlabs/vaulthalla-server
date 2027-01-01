import assert from 'node:assert/strict'
import test from 'node:test'
import { aboutVault, vaultHeadline, vaultRows, type AboutFinding, type Reading, type Readings, type VaultCheckId, type VaultFacts } from './checks.ts'

const ready = <T,>(data: T): Reading<T> => ({ state: 'ready', data })
const VAULT: VaultFacts = { id: 4, hasBucket: true, active: true, quota: 0, trouble: null }
const SYNCED = Math.floor(Date.now() / 1000)
const WELL: Readings = {
  base: ready({ capacity: { logical_size: 2e9, file_count: 12, directory_count: 1 } }),
  storage: ready({ type: 's3', bucket: 'b', active: true, backend_status: 'healthy', vault_size_bytes: 1e9 }),
  retention: ready({ cleanup_status: 'healthy' }),
  sync: ready({ overall_status: 'healthy', sync_enabled: true, last_success_at: SYNCED, bytes_up_24h: 1e9, bytes_down_24h: 1e9 }),
  activity: ready({ uploads_24h: 2, deletes_24h: 1, renames_24h: 9 }),
  operations: ready({ overall_status: 'healthy' }),
  security: ready({ overall_status: 'healthy', encryption_status: 'encrypted', file_count: 12 }),
  backup: ready({ backup_policy_present: false, recovery_readiness: 'unknown' }),
  recovery: ready({ mode: 'local_snapshots' }),
  shares: ready({ active_links: 3, public_links: 1, downloads_24h: 1 }),
  pricing: ready({ current_monthly_spend: '1.84000000', projected_monthly_spend: '2.31', currency: 'USD' }),
}
const FAILED_SYNC = { overall_status: 'error', last_error_message: '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>', latest_event: { status: 'error' } }
const rows = (over: Partial<Readings> = {}, vault: Partial<VaultFacts> = {}, findings: AboutFinding[] = []) => vaultRows({ ...VAULT, ...vault }, { ...WELL, ...over }, findings)
const row = (id: VaultCheckId, over: Partial<Readings> = {}, vault: Partial<VaultFacts> = {}, findings: AboutFinding[] = []) => rows(over, vault, findings).rows.find(r => r.id === id)?.row
const say = (over: Partial<Readings> = {}, vault: Partial<VaultFacts> = {}, findings: AboutFinding[] = []) => {
  const known = rows(over, vault, findings).rows.flatMap(r => r.row ?? [])
  return vaultHeadline({ ...VAULT, ...vault }, known, findings)
}
const finding = (over: Partial<AboutFinding> & Record<string, unknown> = {}) => ({ class: 'system.storage.sync_failing', card_id: 'system.storage', severity: 'error', state: 'active', message: '2 vaults fail to sync.', ...over })

test('a vault that is well: one fact and one figure for each row', () => {
  assert.deepEqual(rows().rows.map(({ id, row }) => [id, row?.state, row?.fact.replace(/^(Last success) .*/, '$1'), row?.figure]), [
    ['sync', 'healthy', 'Last success', '2 GB in 24 hours'],
    ['storage', 'healthy', '12 files in 1 folder', '2 GB'],
    ['activity', 'healthy', '9 renames, 2 uploads', '12 changes in 24 hours'],
    ['protection', 'healthy', 'Encrypted', 'Local snapshots'],
    ['shares', 'healthy', '3 active links, 1 public', '1 download in 24 hours'],
    ['cost', 'healthy', '$1.84 spent this month', '$2.31 projected'],
  ])
  assert.deepEqual(say(), { state: 'healthy', title: 'All is well', detail: null })
})

test('what this account may not read, and what the server has no price for, is left out', () => {
  const hidden = { state: 'hidden' } as const
  assert.deepEqual(rows({ security: hidden, backup: hidden, recovery: hidden, shares: hidden, pricing: ready({ currency: 'USD', active_policies: 0 }) }).rows.map(r => r.id), ['sync', 'storage', 'activity'])
  assert.equal(rows(Object.fromEntries(Object.keys(WELL).map(k => [k, hidden]))).refused, true)
  // A role that may read nothing but the settings still has its row.
  const told = (mode: string) => row('protection', { security: hidden, backup: hidden, recovery: ready({ mode }) })
  assert.deepEqual([told('local_snapshots')?.state, told('local_snapshots')?.fact], ['healthy', 'Local snapshots'])
  // Nor is it told that the server doesn't say how the files are encrypted: this account may not ask.
  assert.deepEqual([told('off')?.state, told('off')?.fact], ['idle', 'Recovery off'])
})

test('a reading that is on its way is not guessed at; one that failed says so', () => {
  assert.equal(row('storage', { retention: { state: 'loading' } }), undefined)
  const failed = row('sync', { sync: { state: 'failed', error: 'no snapshot' } })
  assert.deepEqual([failed?.state, failed?.fact, failed?.reasons, failed?.failed], ['unknown', 'The server couldn’t say', [{ text: 'No snapshot' }], true])
  assert.equal(say({ sync: { state: 'failed', error: 'x' } }).title, '1 check can’t report')
})

test('a vault without a bucket has nothing to sync, but its runs that fail are told', () => {
  assert.equal(row('sync', {}, { hasBucket: false })?.fact, 'No bucket. Its files are on this server only')
  assert.equal(row('sync', { sync: ready(FAILED_SYNC) }, { hasBucket: false })?.state, 'critical')
})

test('a failing sync: the reason in plain words, what to try and where', () => {
  const failing = row('sync', { sync: ready(FAILED_SYNC) })
  assert.equal(failing?.fact, 'S3 GET failed (HTTP 403): Access Denied')
  assert.deepEqual(failing?.reasons[0].place, { label: 'Sync settings', href: '/vaults/4/sync' })
  assert.match(failing?.reasons[0].advice ?? '', /tries again by itself/)
  assert.deepEqual(say({ sync: ready(FAILED_SYNC) }), { state: 'critical', title: 'Sync needs attention', detail: 'S3 GET failed (HTTP 403): Access Denied' })
  const conflicts = row('sync', { sync: ready({ overall_status: 'warning', conflict_count_open: 2, error_count_24h: 1 }) })
  assert.deepEqual(conflicts?.reasons.map(r => r.place?.href), ['/sync-conflicts', undefined])
  assert.equal(row('sync', { sync: ready({ overall_status: 'healthy', sync_enabled: false }) })?.fact, 'Sync is off')
  assert.equal(row('sync', { sync: { state: 'ready', data: null } })?.fact, 'No run is on record yet')
})

test('storage: a quota, the disk, and a clean-up that is late', () => {
  assert.equal(row('storage', {}, { quota: 8e9 })?.fact, '25% of its 8 GB quota')
  const full = row('storage', { storage: ready({ type: 'local', active: true, backend_status: 'degraded', min_free_space_ok: false, free_space_bytes: 5e8 }) })
  assert.deepEqual([full?.state, full?.fact], ['warning', '500 MB free on its disk, below the minimum.'])
  const late = row('storage', { retention: ready({ cleanup_status: 'overdue', trashed_files_past_retention_count: 1, sync_events_past_retention_count: 7 }) })
  assert.deepEqual([late?.state, late?.reasons.map(r => r.text)], ['critical', ['1 file in the trash is past its time.', '7 entries of the sync history are past their time.']])
  // Nothing was ever deleted, so nothing is known of the clean-up: no reason to doubt the storage.
  assert.equal(row('storage', { retention: ready({ cleanup_status: 'unknown' }) })?.state, 'healthy')
  assert.equal(row('storage', { storage: ready({ active: false, backend_status: 'degraded' }) })?.fact, 'The vault is inactive')
  assert.equal(say({ storage: ready({ active: false, backend_status: 'degraded' }) }, { active: false }).title, 'This vault is inactive')
})

test('activity: what failed and the latest of it; a quiet day says when something happened last', () => {
  const failed = row('activity', { operations: ready({ overall_status: 'critical', stalled_operations: 1, stale_threshold_seconds: 900, failed_operations_24h: 2, recent_operation_errors: [{ error: 'No such file' }] }) })
  assert.deepEqual(failed?.reasons, [{ text: '1 operation has not moved for 15 min.' }, { text: '2 operations failed in 24 hours.', advice: 'The latest: No such file' }])
  assert.match(row('activity', { activity: ready({ last_activity_at: SYNCED }) })?.fact ?? '', /^Last activity /)
  assert.equal(row('activity', { activity: ready({}) })?.fact, 'Nothing recorded yet')
})

test('protection: the worst first, a backup that is not set up is no fault', () => {
  const s = row('protection', { security: ready({ overall_status: 'warning', files_legacy_key_version: 3, unauthorized_access_attempts_24h: 1, last_denied_access_reason: 'wrong password' }), backup: ready({ backup_policy_present: true, recovery_readiness: 'failing', last_error: 'disk full' }) })
  assert.deepEqual([s?.state, s?.reasons.map(r => r.text)], ['critical', ['The last backup failed: disk full', 'Share links refused 1 request in 24 hours.', '3 files still use an older key.']])
  assert.equal(row('protection', { security: ready({ overall_status: 'unknown', file_count: 0 }) })?.fact, 'Nothing to encrypt yet')
  assert.equal(row('protection', { security: ready({ overall_status: 'unknown', file_count: 3 }) })?.state, 'unknown')
})

test('cost: only with a price or a budget, and a budget that blocks is the worst', () => {
  assert.equal(row('cost', { pricing: ready({ currency: 'USD', active_policies: 2 }) })?.fact, 'Within budget')
  const blocked = row('cost', { pricing: ready({ currency: 'USD', blocked_syncs_24h: 1, warning_notifications: 2 }) })
  assert.deepEqual([blocked?.state, blocked?.reasons.length, blocked?.fact], ['critical', 2, 'Budgets blocked 1 sync in the last 24 hours.'])
})

test('a finding is about the vaults it names, and says of each what it knows', () => {
  const both = finding({ subjects: [{ kind: 'vault', id: '4', name: 'Photos', detail: 'access denied' }, { kind: 'vault', id: '5', name: 'Tapes', detail: 'gone' }] })
  assert.deepEqual(aboutVault([both, finding()], 4).map(f => f.message), ['Access denied'])
  assert.deepEqual(aboutVault([both], 44), [])
  const titles = ['A vault keeps failing to sync', "A vault's syncs keep stopping early", 'A bucket is read only']
  assert.deepEqual(aboutVault(titles.map(class_title => ({ ...both, class_title })), 4).map(f => [f.title_here, f.class_title]), [
    ['This vault keeps failing to sync', titles[0]],
    ["This vault's syncs keep stopping early", titles[1]],
    [titles[2], titles[2]],
  ])
})

test('each thing counts once: a finding speaks for its row', () => {
  const mine = [finding({ message: 'Access denied' })]
  assert.equal(say({ sync: ready(FAILED_SYNC) }, {}, mine).title, 'Sync needs attention')
  assert.equal(say({ sync: ready(FAILED_SYNC), operations: ready({ overall_status: 'warning', failed_operations_24h: 1 }) }, {}, mine).title, '2 things need attention')
  // The row is no better than the finding, whatever its own reading says.
  assert.deepEqual([row('sync', {}, {}, mine)?.state, row('sync', {}, {}, mine)?.fact], ['critical', 'Access denied'])
  // Seen already: still critical, and no news.
  assert.deepEqual(say({ sync: ready(FAILED_SYNC) }, {}, [finding({ state: 'acknowledged' })]), { state: 'critical', title: 'Nothing new', detail: '1 problem still open, already seen' })
})
