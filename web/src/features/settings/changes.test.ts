import { test } from 'node:test'
import assert from 'node:assert/strict'
import { changesOf, describe, edit, live, patchOf, without, type Edits } from './changes.ts'
import type { JsonObject } from './patch.ts'

const settings: JsonObject = {
  websocket_server: { enabled: true, port: 36969, later: 'kept' },
  sharing: { enabled: true, public_urls: ['https://a.example.com'] },
  caching: { max_size_bytes: 10_000_000_000 },
}

test('one draft over all groups sends only what changed', () => {
  let edits: Edits = {}
  edits = edit(edits, ['websocket_server', 'port'], 40000, 36969)
  edits = edit(edits, ['sharing', 'public_urls'], ['https://b.example.com'], ['https://a.example.com'])
  assert.deepEqual(patchOf(settings, edits), { websocket_server: { port: 40000 }, sharing: { public_urls: ['https://b.example.com'] } })
  assert.deepEqual(changesOf(settings, edits).map(c => [c.setting.key, c.before, c.after, c.restart]), [
    ['websocket_server.port', '36969', '40000', true],
    ['sharing.public_urls', 'https://a.example.com', 'https://b.example.com', false],
  ])
})

test('a value put back is no change, and neither is one the server has meanwhile', () => {
  const made = edit({}, ['websocket_server', 'port'], 40000, 36969)
  assert.deepEqual(edit(made, ['websocket_server', 'port'], 36969, 36969), {})
  assert.deepEqual(changesOf({ websocket_server: { port: 40000 } }, made), [])
})

test('what is typed while the rest is saved stays', () => {
  const saved = edit({}, ['websocket_server', 'port'], 40000, 36969)
  const typed = edit(edit(saved, ['sharing', 'enabled'], false, true), ['websocket_server', 'port'], 40001, 36969)
  assert.deepEqual(Object.keys(without(typed, saved)).sort(), ['sharing.enabled', 'websocket_server.port'])
  assert.deepEqual(without(saved, saved), {})
})

test('values are shown in words', () => {
  assert.equal(describe({ kind: 'bool' }, false), 'Off')
  assert.equal(describe({ kind: 'int', unit: 'days' }, 1), '1 day')
  assert.equal(describe({ kind: 'int', unit: 'minutes' }, 30), '30 minutes')
  assert.equal(describe({ kind: 'bytes' }, 5e9), '5 GB')
  assert.equal(describe({ kind: 'durationString' }, '90d'), '90 days')
  assert.equal(describe({ kind: 'logLevel' }, 2), 'Info')
  assert.equal(describe({ kind: 'optionalText' }, null), 'Not set')
  assert.equal(describe({ kind: 'tags' }, []), 'None')
})

test('two sizes that read the same are told apart', () => {
  const [change] = changesOf(settings, edit({}, ['caching', 'max_size_bytes'], 10_000_000_001, 10_000_000_000))
  assert.notEqual(change.before, change.after)
})

test('an edit the server has by now is dropped, the others are kept as they are', () => {
  let edits: Edits = {}
  edits = edit(edits, ['websocket_server', 'port'], 40000, 36969)
  edits = edit(edits, ['caching', 'max_size_bytes'], 25_000_000_000, 10_000_000_000)
  assert.equal(live(settings, edits), edits)
  const saved: JsonObject = { ...settings, websocket_server: { enabled: true, port: 40000, later: 'kept' } }
  assert.deepEqual(Object.keys(live(saved, edits)), ['caching.max_size_bytes'])
  assert.deepEqual(live({ ...saved, caching: { max_size_bytes: 25_000_000_000 } }, edits), {})
})
