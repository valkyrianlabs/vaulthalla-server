import assert from 'node:assert/strict'
import test from 'node:test'
import { parseOverview } from '../model.ts'
import { checkIdOf, checkRows, headline } from './checks.ts'

const metric = (key: string, value: string, numeric: number | null = null) => ({ key, label: key, value, numeric_value: numeric, tone: 'healthy' })
const card = (id: string, severity: string, metrics: object[] = [], extra = {}) => ({ id, title: id, severity, available: true, metrics, warnings: [], errors: [], ...extra })
const quiet = [
  card('system.health', 'healthy', [metric('services', '37/37')]),
  card('system.threadpools', 'healthy'),
  card('system.connections', 'healthy', [metric('sessions', '6', 6)]),
  card('system.trends', 'info'),
  card('system.fuse', 'info', [metric('ops', '0', 0), metric('alertable_errors', '0', 0)]),
  card('system.fs_cache', 'healthy', [metric('requests', '5', 5)]),
  card('system.http_cache', 'info', [metric('requests', '0', 0)]),
  card('system.storage', 'healthy', [metric('vaults', '13', 13), metric('s3', '9', 9)]),
  card('system.retention', 'healthy'),
  card('system.db', 'healthy', [metric('connections', '10', 10), metric('max_connections', '100', 100), metric('cache_hit', '99.1%', 0.991)]),
  card('system.operations', 'healthy', [metric('failed_24h', '0', 0), metric('in_progress', '0', 0), metric('pending', '0', 0)]),
  card('system.pricing_budget', 'info', [metric('active_policies', '0', 0)]),
  ...['alerts', 'vaults', 'catalog', 'overrides', 'providers'].map(id => card(`system.pricing_${id}`, 'healthy')),
]
const overviewOf = (cards: object[]) => parseOverview({ overall_status: 'healthy', checked_at: 1, cards, attention: [], sections: [] })
const rows = (findings: { class: string; card_id: string; severity: string; message: string }[] = [], cards: object[] = quiet) =>
  Object.fromEntries(checkRows(overviewOf(cards), { findings }).map(r => [r.id, r]))
const found = (cls: string, severity: string, message: string) => ({ class: cls, card_id: cls.split('.').slice(0, 2).join('.'), severity, message })

test('a quiet server: every row has a fact and a state, and info is never Unknown', () => {
  const r = rows()
  assert.deepEqual(Object.values(r).map(x => x.state), ['healthy', 'idle', 'healthy', 'healthy', 'healthy', 'healthy', 'idle'])
  assert.equal(r.runtime.fact, '37 of 37 services running')
  assert.equal(r.runtime.figure, '6 sessions')
  assert.equal(r.filesystem.fact, 'No traffic since the server started')
  assert.match(r.database.fact, /^99\.1% of reads/)
  assert.equal(r.database.figure, '10 of 100 connections')
  assert.equal(r.operations.fact, 'Nothing failed in 24 hours')
  assert.equal(r.cost.fact, 'No budget is set')
})

test('a row leads with its worst finding', () => {
  const r = rows([found('system.fuse.errors', 'error', 'FUSE fails'), found('system.fs_cache.low', 'warning', 'Cache is cold')])
  assert.equal(r.filesystem.state, 'critical')
  assert.equal(r.filesystem.fact, 'FUSE fails')
})

test('a failing sync is the Sync row’s, and the storage row stays healthy', () => {
  const cards = quiet.map(c => (c.id === 'system.storage' ? { ...c, severity: 'warning' } : c))
  const r = rows([found('system.storage.sync_failing', 'warning', 'Photos is not syncing')], cards)
  assert.equal(r.sync.state, 'warning')
  assert.equal(r.storage.state, 'healthy')
  assert.equal(checkIdOf({ class: 'system.storage.low_disk', card_id: 'system.storage' }), 'storage')
  // A vault whose runs keep stalling (a request limit, say) is a sync matter too: Sync must not read healthy beside it.
  const stalling = rows([found('system.storage.sync_stalling', 'warning', 'Budgeted keeps stalling')], cards)
  assert.deepEqual([stalling.sync.state, stalling.storage.state], ['warning', 'healthy'])
})

test('a check that could not be made is Unknown, and says why', () => {
  const cards = quiet.map(c => (c.id === 'system.db' ? card('system.db', 'unknown', [], { available: false, unavailable_reason: 'The database did not answer' }) : c))
  assert.deepEqual([rows([], cards).database.state, rows([], cards).database.fact], ['unknown', 'The database did not answer'])
  assert.equal(rows([found('system.db.unavailable', 'warning', 'No stats')]).database.state, 'unknown')
})

test('a queue with something stalled is not idle', () => {
  const ops = (running: number, waiting: number, stalled: number, uploads: number) =>
    quiet.map(c => (c.id === 'system.operations' ? card(c.id, 'error', [['in_progress', running], ['pending', waiting], ['stalled', stalled], ['stalled_uploads', uploads]].map(([k, n]) => metric(String(k), String(n), Number(n)))) : c))
  const stuck = [found('system.operations.stalled', 'error', '1 upload has not moved')]
  assert.equal(rows().operations.figure, 'Queue idle')
  assert.equal(rows(stuck, ops(0, 0, 1, 1)).operations.figure, '1 stalled')
  // The stalled operation is one of the three.
  assert.equal(rows(stuck, ops(2, 1, 1, 0)).operations.figure, '1 stalled, 2 others')
  assert.equal(rows([], ops(2, 1, 0, 0)).operations.figure, '2 running, 1 waiting')
  // The finding is there before the card says it.
  assert.equal(rows(stuck).operations.figure, null)
})

test('the headline answers the question', () => {
  const calm = Object.values(rows())
  const say = (findings: { severity: string; state: string }[], r = calm) => {
    const h = headline(r, findings)
    return [h.state, h.title]
  }
  assert.deepEqual(say([]), ['healthy', 'All is well'])
  assert.deepEqual(say([{ severity: 'warning', state: 'active' }]), ['warning', '1 thing needs attention'])
  assert.deepEqual(say([{ severity: 'warning', state: 'active' }, { severity: 'error', state: 'active' }]), ['critical', '2 things need attention'])
  assert.deepEqual(say([{ severity: 'warning', state: 'silenced' }]), ['warning', 'Nothing new'])
  // Silenced is not "already seen".
  assert.equal(headline(calm, [{ severity: 'warning', state: 'silenced' }]).detail, '1 silenced, still open')
  assert.equal(headline(calm, [{ severity: 'warning', state: 'active' }, { severity: 'warning', state: 'silenced' }]).detail, null)
  assert.equal(headline(calm, [{ severity: 'warning', state: 'active' }, { severity: 'warning', state: 'acknowledged' }]).detail, '1 more already seen')
  assert.equal(headline(calm, [{ severity: 'warning', state: 'acknowledged' }, { severity: 'warning', state: 'silenced' }]).detail, '1 problem still open, already seen')
  // A check the server marks without a finding: the title follows its chip.
  const marked = calm.map((r, i) => (i ? r : { ...r, state: 'warning' as const, fact: 'Error rate is above 2%.' }))
  assert.deepEqual(headline(marked, []), { state: 'warning', title: '1 check needs a look', detail: 'Error rate is above 2%.' })
  assert.deepEqual(say([], marked.map((r, i) => (i === 1 ? { ...r, state: 'critical' as const } : r))), ['critical', '2 checks need a look'])
  assert.deepEqual(say([{ severity: 'warning', state: 'active' }], marked), ['warning', '1 thing needs attention'])
  assert.deepEqual(say([], calm.map((r, i) => (i ? r : { ...r, state: 'unknown' as const }))), ['unknown', '1 check can’t report'])
})
