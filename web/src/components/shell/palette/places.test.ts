import assert from 'node:assert/strict'
import test from 'node:test'
import { placeName } from './places.ts'

const known = { pages: new Map([['/health/storage', { label: 'Storage', hint: 'Health' }]]), vaults: new Map([[5, 'Family']]) }

test('a place is told by the names in its address', () => {
  assert.deepEqual(placeName('/health/storage', known), { label: 'Storage', hint: 'Health' })
  assert.deepEqual(placeName('/files/5', known), { label: 'Family', hint: 'Files' })
  assert.deepEqual(placeName('/files/5/Photos/Summer%202026', known), { label: 'Summer 2026', hint: 'Files › Family › Photos' })
  assert.deepEqual(placeName('/vaults/5/settings', known), { label: 'Family settings', hint: 'Vault' })
  assert.deepEqual(placeName('/users/hannah', known), { label: 'hannah', hint: 'User' })
})

test('what has no name, or is gone, is left out', () => {
  for (const path of ['/files/6', '/vaults/9/settings', '/roles/admin/3', '/credentials/1', '/users/new', '/files/5x', '/']) assert.equal(placeName(path, known), null, path)
})
