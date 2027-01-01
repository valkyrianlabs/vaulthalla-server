import assert from 'node:assert/strict'
import test from 'node:test'
import { beforeOpening, grouped, historyOf, runHref, type Known } from './moments.ts'

const fuse = { source: 'system.fuse' }
const known = (over: Partial<Known> = {}): Known => ({ class: 'system.fuse.error_rate_high', subject: '', card_id: 'system.fuse', severity: 'error', title: 'Files fail', opened_at: 50, ...over })
const event = (kind: string, at: number, over = {}) => ({ kind, at, class: 'system.fuse.error_rate_high', subject: '', title: 'Files fail', severity: 'error', opened_at: null, ...over })
const none = new Map<string, string>()

test('findings about the metric are marked, with the time they were open', () => {
  const h = historyOf(fuse, [100, 200], { events: [event('finding_cleared', 150), event('finding_opened', 120), event('finding_opened', 130, { class: 'system.db.warning' }), event('sync_failed', 140)] }, [], none)
  assert.deepEqual(h.moments.map(m => [m.kind, m.at]), [['opened', 120], ['cleared', 150]])
  assert.deepEqual(h.open, [{ from: 120, to: 150, severity: 'error' }])
})

test('open before the window and still open at its end', () => {
  assert.deepEqual(historyOf(fuse, [100, 200], { events: [event('finding_cleared', 150, { opened_at: 20 })] }, [], none).open, [{ from: 100, to: 150, severity: 'error' }])
  assert.deepEqual(historyOf(fuse, [100, 200], { events: [event('finding_opened', 180)] }, [known({ opened_at: 180 })], none).open, [{ from: 180, to: 200, severity: 'error' }])
  // Open the whole time: no event says so, the finding does.
  assert.deepEqual(historyOf(fuse, [100, 200], { events: [] }, [known()], none).open, [{ from: 100, to: 200, severity: 'error' }])
})

test('worse from a moment on is another shade', () => {
  const h = historyOf(fuse, [100, 200], { events: [event('finding_opened', 110, { severity: 'warning' }), event('finding_severity_changed', 150)] }, [], none)
  assert.deepEqual(h.open, [{ from: 110, to: 150, severity: 'warning' }, { from: 150, to: 200, severity: 'error' }])
})

test('the server starting is told for every metric; what is cut off is said', () => {
  const h = historyOf({ source: 'system.db' }, [100, 200], { truncated: true, events: [event('version_changed', 160, { class: null, version: '1.46.0' })] }, [], none)
  assert.deepEqual(h.moments.map(m => m.title), ['The server started with version 1.46.0'])
  assert.equal(h.truncatedAt, 160)
})

test('a server without the list still tells what is open now', () => {
  const h = historyOf(fuse, [100, 200], null, [known({ opened_at: 120 }), known({ class: 'x', card_id: 'system.db' }), known({ class: 'old', opened_at: null })], none)
  assert.deepEqual(h.moments.map(m => m.at), [120])
  assert.deepEqual(h.open, [{ from: 120, to: 200, severity: 'error' }])
})

test('the catalog knows a class’s card better than its name; both caches are the caches', () => {
  const cards = new Map([['odd.class', 'system.http_cache']])
  assert.equal(historyOf({ source: 'system.cache' }, [0, 10], { events: [event('finding_opened', 5, { class: 'odd.class' })] }, [], cards).moments.length, 1)
})

test('a failed sync is told for every metric, with its run; a server that doesn’t name the run tells none', () => {
  const sync = (at: number, run_id: number | null, vault_id = 4) => event('sync_failed', at, { class: null, vault_id, vault_name: vault_id === 4 ? 'Photos' : null, run_id })
  const h = historyOf({ source: 'system.db' }, [100, 200], { events: [sync(170, 9), sync(160, 8), sync(150, 7, 5), sync(140, 6), sync(130, null), sync(50, 5)] }, [], none)
  assert.deepEqual(h.moments.map(m => m.run?.id), [6, 7, 8, 9])
  assert.equal(runHref(h.moments[0].run!), '/vaults/4/sync?run=6')
  assert.deepEqual(h.open, [])
  // One after another is one line for each vault, at the newest.
  assert.deepEqual(grouped(h.moments).map(m => [m.title, m.run?.id, m.at]), [['A sync of vault 5 failed', 7, 150], ['3 syncs of Photos failed', 9, 170]])
  // Something else in between keeps them apart.
  const apart = historyOf({ source: 'system.db' }, [100, 200], { events: [sync(170, 9), event('server_started', 160, { class: null }), sync(140, 6)] }, [], none)
  assert.deepEqual(grouped(apart.moments).map(m => m.title), ['A sync of Photos failed', 'The server started', 'A sync of Photos failed'])
})

test('a changed configuration is told for every metric, by whom and without the log’s mark', () => {
  const change = (at: number, message: string, actor: string | null = null) => event('config_changed', at, { class: null, title: null, severity: null, message, actor })
  const h = historyOf({ source: 'system.db' }, [100, 200], { omitted: [], events: [change(170, '[trash] cooper set the trash', 'cooper'), change(160, '[peer] Link policy changed', 'ana'), change(150, '[ops::config] sharing -> on'), change(140, '', 'ana'), change(50, 'old')] }, [], none)
  assert.deepEqual(h.moments.map(m => [m.kind, m.title]), [
    ['configured', 'ana changed the configuration'],
    ['configured', 'sharing -> on'],
    ['configured', 'Link policy changed, by ana'],
    ['configured', 'cooper set the trash'],
  ])
  assert.equal(h.hidesChanges, false)
  assert.equal(historyOf(fuse, [100, 200], { omitted: ['config_changed'], events: [] }, [], none).hidesChanges, true)
})

test('a fix is told where a sync failed, and before its own finding opened', () => {
  const fix = event('fix', 150, { class: 'system.storage.sync_failing', title: 'An outage is over', severity: null, message: 'Vault 4: Fixed by itself: the sync ran at once.' })
  const told = historyOf({ source: 'system.db' }, [100, 200], { omitted: [], events: [fix] }, [], none)
  assert.deepEqual(told.moments.map(m => [m.kind, m.title, m.finding]), [['fix', 'Vault 4: Fixed by itself: the sync ran at once.', null]])
  assert.deepEqual(told.open, [])
  assert.equal(beforeOpening({ class: 'system.storage.sync_failing', subject: '' }, 200, { events: [fix] }).moments.length, 1)
})
