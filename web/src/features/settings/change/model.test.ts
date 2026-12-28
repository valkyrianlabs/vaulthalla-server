import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { ALL, answerOf, before, next, ONE_VAULT, partOf, search, searchVaults, sentence, type Catalog } from './model.ts'

// The list as the server sends it (tests/e2e/fixtures/settingsChange.json), with two vaults. The terminal's side of the
// same is core/tests/unit/test_settings_change.cpp.
const list = JSON.parse(readFileSync(new URL('../../../../tests/e2e/fixtures/settingsChange.json', import.meta.url), 'utf8'))
const set = (id: string, answer: string, own = true) => ({ id, answer, own })
const documents = { id: 4, name: 'Documents', parts: [set('trash', 'Like the whole server: One day', false), set('versions', 'Off'), set('place', 'On this server')] }
const photos = { id: 7, name: 'Photos', parts: [set('trash', 'One week'), set('versions', 'The last 10'), set('conflicts', 'The later one'), set('place', 'In a bucket as well')] }
const catalog: Catalog = { ...list, vaults: [documents, photos] }
const say = (picked: Parameters<typeof sentence>[1], choice?: string) => sentence(catalog, picked, choice).map(c => c.text).join(' › ')

test('asks only what is open', () => {
  assert.equal(next(catalog, {}).step, 'topic')
  assert.equal(next(catalog, { topic: 'deleted' }).step, 'part')
  assert.equal(next(catalog, { topic: 'deleted', part: 'trash' }).step, 'vault')
  assert.equal(next(catalog, { topic: 'deleted', part: 'trash', vault: ALL }).step, 'question')
  assert.equal(next(catalog, { topic: 'deleted', part: 'trash', vault: ALL, choice: 'week' }).step, 'review')
  // One setting in the topic, and none of the vaults has its own.
  assert.deepEqual(next(catalog, { topic: 'links' }), { picked: { topic: 'links', part: 'links', vault: ALL }, step: 'question' })
  assert.deepEqual(next(catalog, { part: 'conflicts' }), { picked: { part: 'conflicts', vault: '7' }, step: 'question' })
  assert.equal(next(catalog, { topic: ONE_VAULT }).step, 'vault')
  assert.equal(next(catalog, { topic: ONE_VAULT, vault: '4' }).step, 'part')
  assert.equal(next(catalog, { part: 'cost_warning', choice: 'on' }).step, 'amount')
  assert.equal(next(catalog, { part: 'cost_warning', choice: 'on', amount: '10' }).step, 'review')
  const alone = { ...catalog, vaults: [documents] }
  assert.equal(next(alone, { part: 'trash' }).step, 'question')
  assert.equal(next(alone, { topic: ONE_VAULT }).picked.vault, '4')
})

test('an old link starts over instead of failing', () => {
  for (const gone of [{ part: 'nonsense' }, { part: 'trash', vault: '99' }, { topic: 'nonsense' }])
    assert.deepEqual(next(catalog, gone), { picked: {}, step: 'topic' })
  // One that names a vault without this setting asks which vault.
  assert.equal(next(catalog, { part: 'conflicts', vault: '4', choice: 'ask' }).picked.vault, '7')
  assert.equal(next(catalog, { part: 'idle', vault: '4' }).picked.vault, ALL)
})

test('says it in one sentence, and goes back to any part of it', () => {
  const picked = { topic: 'deleted', part: 'trash', vault: ALL, choice: 'week' }
  assert.equal(say(picked, 'One week'), 'deleted files and vaults › how long files are kept › in all vaults › one week')
  assert.equal(say({ topic: ONE_VAULT, vault: '7', part: 'versions' }), 'just one vault › “Photos” › earlier versions')
  assert.equal(say({ topic: 'links', part: 'links', vault: ALL }), 'who may open links')
  assert.deepEqual(before(picked, 'vault'), { topic: 'deleted', part: 'trash' })
  assert.deepEqual(before(picked, 'topic'), {})
  assert.deepEqual(before({ topic: ONE_VAULT, vault: '7', part: 'versions', choice: 'no' }, 'part'), { topic: ONE_VAULT, vault: '7' })
  assert.equal(answerOf(catalog, partOf(catalog, 'versions')!, {}), 'Each vault has its own')
  assert.equal(answerOf(catalog, partOf(catalog, 'trash')!, { vault: '7' }), 'One week')
})

test('finds what people type', () => {
  const found = (typed: string) => search(catalog, typed).map(p => p.id).join(' ')
  assert.equal(found('trash'), 'trash deleted_vaults')
  assert.equal(found('logout'), 'idle')
  assert.equal(found('Price'), 'prices cost_warning')
  assert.equal(found('trash xyzzy'), '')
  assert.equal(found('  '), '')
  assert.deepEqual(searchVaults(catalog, 'pho').map(v => v.id), [7])
})
