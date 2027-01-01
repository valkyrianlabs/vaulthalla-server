import assert from 'node:assert/strict'
import test from 'node:test'
import { movedHref } from './moved.ts'
import { PAGES, leadsHere, onPage, pageAt, pageHeadline } from './pages.ts'
import { uptimeText } from './model.ts'
import { CHECKS, type CheckRow } from './overview/checks.ts'

const row = (id: CheckRow['id'], over: Partial<CheckRow> = {}): CheckRow => ({ id, state: 'healthy', word: null, fact: 'fact', lead: 'lead', figure: null, ...over })
const finding = (cls: string, card_id: string, over = {}) => ({ class: cls, card_id, severity: 'warning', message: 'm', state: 'active', title: 'Card', class_title: `${cls} title`, ...over })
const filesystem = pageAt('/health/filesystem')!
const storage = pageAt('/health/storage')!

test('every check of the overview leads to a page that is about it, or away from Health', () => {
  for (const check of CHECKS) if (check.href.startsWith('/health')) assert.equal(pageAt(check.href)?.checks[0], check.id)
  assert.ok(PAGES.every(p => p.figures.length >= 2 && p.figures.length <= 4))
})

test('a page says its one problem by name, several by number, and none as what was measured', () => {
  const one = finding('system.fuse.error_rate_high', 'system.fuse', { severity: 'error' })
  assert.deepEqual(pageHeadline(filesystem, [row('filesystem')], [one, finding('system.db.warning', 'system.db')]), { state: 'critical', title: 'system.fuse.error_rate_high title', detail: null })
  assert.equal(pageHeadline(filesystem, [], [one, finding('system.fs_cache.x', 'system.fs_cache')]).title, '2 things need attention')
  assert.equal(pageHeadline(filesystem, [], [{ ...one, state: 'silenced' }]).title, 'Nothing new')
  assert.deepEqual(pageHeadline(filesystem, [row('filesystem')], []), { state: 'healthy', title: 'lead', detail: null })
})

test('what couldn’t be checked is unknown, not well', () => {
  const away = finding('system.fuse.unavailable', 'system.fuse')
  assert.deepEqual(pageHeadline(filesystem, [row('filesystem', { state: 'unknown', fact: 'The database is away.' })], [away]), { state: 'unknown', title: 'Filesystem can’t be checked', detail: 'The database is away.' })
})

test('the storage page also has the findings about syncs, as the server’s links lead there', () => {
  assert.ok(onPage(storage, { class: 'system.storage.sync_failing', card_id: 'system.storage' }))
  assert.ok(!onPage(storage, { class: 'system.db.warning', card_id: 'system.db' }))
})

test('a link that only leads to the top of its own page is no way out', () => {
  assert.ok(leadsHere('/health/filesystem#fuse', '/health/filesystem'))
  assert.ok(leadsHere('/health/storage#database', '/health/database'))
  assert.ok(!leadsHere('/health/storage#trash', '/health/storage'))
  assert.ok(!leadsHere('/health/filesystem', '/health'))
  assert.equal(movedHref('/health/storage#trash'), '/health/storage#trash')
})

test('a server that just started isn’t up for 0 ms', () => {
  assert.deepEqual([null, 0, 59, 60, 119, 3 * 86_400].map(uptimeText), [null, 'less than a minute', 'less than a minute', '1 min', '1 min', '3 d'])
})
