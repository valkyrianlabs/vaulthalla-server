import assert from 'node:assert/strict'
import test from 'node:test'
import { match, search, type Entry } from './search.ts'

const entry = (label: string, over: Partial<Entry> = {}): Entry => ({ id: label, kind: 'page', label, ...over })
const ENTRIES = [
  entry('Files', { words: 'browse upload download' }),
  entry('S3 gateway'),
  entry('Settings', { words: 'config' }),
  entry('Linked servers', { words: 'peer mirror' }),
  entry('Link a server', { kind: 'action', words: 'pair peer' }),
  entry('New vault', { kind: 'action', words: 'create bucket' }),
  entry('Family', { kind: 'vault', hint: 'Files' }),
  entry('Family settings', { kind: 'vault' }),
  entry('Größen', { kind: 'vault' }),
  entry('Thumbnail sizes', { kind: 'setting', hint: 'Storage › Thumbnails', words: 'caching.thumbnails.sizes' }),
]
const first = (typed: string) => search(ENTRIES, typed)[0]?.hits[0]?.entry.label

test('the start of a name, its initials, a slip of the finger and accents all find it', () => {
  assert.equal(first('fil'), 'Files')
  assert.equal(first('sgw'), undefined)
  assert.equal(first('sg'), 'S3 gateway')
  assert.equal(first('setings'), 'Settings')
  assert.equal(first('stetings'), 'Settings')
  assert.equal(first('linked serevrs'), 'Linked servers')
  assert.equal(first('grossen'), undefined)
  assert.equal(first('groß'), 'Größen')
})

test('every word has to be somewhere, in any order', () => {
  assert.equal(first('family set'), 'Family settings')
  assert.equal(first('set fam'), 'Family settings')
  assert.equal(first('storage thumb'), 'Thumbnail sizes')
  assert.deepEqual(search(ENTRIES, 'family zebra'), [])
})

test('a name beats a word beside it, and the best kind comes first', () => {
  assert.deepEqual(search(ENTRIES, 'link').map(s => s.kind), ['action', 'page'])
  assert.equal(first('create'), 'New vault')
  assert.equal(first('files'), 'Files')
})

test('the letters that matched are marked', () => {
  assert.deepEqual(match(entry('S3 gateway'), 'gate')?.marks, [[3, 7]])
  assert.deepEqual(match(entry('S3 gateway'), 'sg')?.marks, [[0, 1], [3, 4]])
  assert.deepEqual(match(entry('Größen'), 'gro')?.marks, [[0, 3]])
  assert.deepEqual(match(entry('Settings', { words: 'config' }), 'conf')?.marks, [])
})

test('each kind shows its best few', () => {
  const many = Array.from({ length: 40 }, (_, i) => entry(`Vault ${i}`, { id: String(i), kind: 'vault' }))
  assert.equal(search(many, 'vault')[0].hits.length, 6)
})
