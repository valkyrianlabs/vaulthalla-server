import { test } from 'node:test'
import assert from 'node:assert/strict'
import { allCopy, OPAQUE_MIRROR_COPY as C } from './copy.ts'
import { actionFor, openLinks, sideSentence, STATE_TEXT, type OpaqueLink } from './model.ts'

const link = (over: Partial<OpaqueLink> = {}): OpaqueLink => ({
  id: 4,
  link_uid: '0b6f5e1c-3d2a-4c8b-9e7f-1a2b3c4d5e6f',
  side: 'core',
  peer_id: 2,
  peer: { id: 2, node_id: 'node-vps', name: 'vps', revoked: false },
  vault_uid: 'AAAAAAAAAAAAAAAAAAAAAAAAAA',
  vault_id: 3,
  display_name: 'Finance',
  size_bytes: 4096,
  retention: 5,
  retention_override: false,
  owner_node_id: 'node-core',
  owner_key_fingerprint: 'a'.repeat(64),
  state: 'offered',
  told: true,
  reason: null,
  detail: null,
  attempts: 0,
  last_error: null,
  created_at: 1_800_000_000,
  updated_at: 1_800_000_000,
  expires_at: 1_800_600_000,
  linked_at: null,
  finished_at: null,
  boundary: { version: 'opaque.v1', holds: ['ciphertext'], never: ['keys', 'names', 'paths'] },
  ...over,
})

test('the side reads as who holds what', () => {
  assert.equal(sideSentence(link()), 'offered to vps')
  assert.equal(sideSentence(link({ state: 'linked' })), 'held by vps')
  assert.equal(sideSentence(link({ side: 'host', state: 'pending' })), 'offered by vps')
  assert.equal(sideSentence(link({ side: 'host', state: 'linked' })), 'held here for vps')
  assert.equal(sideSentence(link({ peer: null })), `offered to ${C.unnamedServer}`)
})

test('a host answers a pending offer; a core cancels one not accepted; a linked copy has no action yet', () => {
  assert.equal(actionFor(link({ side: 'host', state: 'pending' })), 'answer')
  assert.equal(actionFor(link({ side: 'core', state: 'offered' })), 'cancel')
  assert.equal(actionFor(link({ state: 'linked' })), null)
  assert.equal(actionFor(link({ side: 'host', state: 'linked' })), null)
  assert.equal(actionFor(link({ state: 'declined' })), null)
})

test('the panel lists open rows newest first', () => {
  const rows = [link({ id: 1 }), link({ id: 3, state: 'cancelled' }), link({ id: 2, state: 'linked' })]
  assert.deepEqual(openLinks(rows).map(r => r.id), [2, 1])
  for (const s of Object.keys(STATE_TEXT)) assert.ok(STATE_TEXT[s as OpaqueLink['state']].label.length > 0)
})

test('the copy states the boundary and that no data flows yet', () => {
  assert.match(C.boundary, /never gets the vault’s keys, file names or paths/)
  assert.match(C.description, /No data flows to an opaque copy yet/)
  assert.match(C.acceptBody('vps'), /No data flows yet/)
  for (const sentence of allCopy()) assert.doesNotMatch(sentence, /sealed vault/i, 'the superseded term')
})
