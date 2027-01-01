import { test } from 'node:test'
import assert from 'node:assert/strict'
import { blocksFor, groupOf, GROUPS, placeOf, sectionsIn, sectionsOf, settingsOf } from './groups.ts'
import { SECTIONS } from './schema.ts'
import type { JsonObject } from './patch.ts'

const settings: JsonObject = {
  websocket_server: { enabled: true, port: 36969, max_connections: 1024 },
  sharing: { enabled: true, public_urls: ['https://files.example.com'], new_switch: true },
  pricing: { enabled: true, source_policy: 'hosted', storage_rates_api: { base_url: 'https://example.com' } },
  caching: { max_size_bytes: 10, max_size_mb: 1 },
  device_server: { port: 1, remote: false },
  brand_new: { size_bytes: 5, name: 'x', deep: { a: 1 } },
}

test('every section belongs to exactly one group, and the groups name no other', () => {
  const named = GROUPS.flatMap(g => g.sections)
  for (const { key } of SECTIONS) assert.equal(named.filter(k => k === key).length, 1, key)
  assert.deepEqual([...named].sort(), SECTIONS.map(s => s.key).sort())
  assert.equal(new Set(GROUPS.map(g => g.id)).size, GROUPS.length)
  // /settings/change is a page of its own.
  assert.ok(!GROUPS.some(g => (g.id as string) === 'change'))
})

test('a section the schema doesn’t know is under Advanced, with its values', () => {
  const unknown = sectionsIn(groupOf('brand_new'), sectionsOf(settings)).at(-1)!
  assert.equal(groupOf('brand_new').id, 'advanced')
  assert.equal(unknown.key, 'brand_new')
  assert.deepEqual(blocksFor(unknown, settings).map(b => b.fields.map(f => [f.key, f.type.kind])), [[['size_bytes', 'bytes'], ['name', 'optionalText']]])
})

test('no setting is shown twice, and an unknown one is in the section it is in', () => {
  const keys = settingsOf(settings).map(s => s.key)
  assert.equal(new Set(keys).size, keys.length)
  assert.equal(settingsOf(settings).find(s => s.key === 'sharing.public_urls')?.section.key, 'public_addresses')
  assert.equal(settingsOf(settings).find(s => s.key === 'sharing.new_switch')?.section.key, 'sharing')
  for (const hidden of ['pricing.source_policy', 'caching.max_size_mb', 'device_server.port']) assert.ok(!keys.includes(hidden), hidden)
})

test('an anchor of the one long page leads to its group', () => {
  const at = (hash: string) => {
    const place = placeOf(hash, settings)
    return place && [place.group.id, place.section, place.setting]
  }
  assert.deepEqual(at('#pricing'), ['connections', 'pricing', undefined])
  assert.deepEqual(at('#trash'), ['storage', 'trash', undefined])
  assert.deepEqual(at('#sharing'), ['security', 'sharing', undefined])
  assert.deepEqual(at('#brand_new'), ['advanced', 'brand_new', undefined])
  assert.deepEqual(at('#setting-websocket_server.port'), ['network', 'websocket_server', 'websocket_server.port'])
  assert.deepEqual(at('#setting-sharing.public_urls'), ['network', 'public_addresses', 'sharing.public_urls'])
  for (const other of ['', '#', '#main', '#setting-nothing.here', '#%']) assert.equal(at(other), null, other)
})
