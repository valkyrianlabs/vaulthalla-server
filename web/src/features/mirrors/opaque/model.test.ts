import { test } from 'node:test'
import assert from 'node:assert/strict'
import { allCopy, OPAQUE_MIRROR_COPY as C } from './copy.ts'
import { copiesToDecide } from './links.ts'
import { actionFor, endNote, incompleteNote, lastErrorOf, nextAttemptOf, openLinks, PUBLISH_TEXT, publishOf, publishReason, sideSentence, STATE_TEXT, waitsOnPerson, type OpaqueLink } from './model.ts'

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
  remove_copy: null,
  copy: null,
  purge_copy: null,
  boundary: { version: 'opaque.v1', holds: ['ciphertext'], never: ['keys', 'names', 'paths'] },
  publish: null,
  ...over,
})

test('the side reads as who holds what', () => {
  assert.equal(sideSentence(link()), 'offered to vps')
  assert.equal(sideSentence(link({ state: 'linked' })), 'held by vps')
  assert.equal(sideSentence(link({ side: 'host', state: 'pending' })), 'offered by vps')
  assert.equal(sideSentence(link({ side: 'host', state: 'linked' })), 'held here for vps')
  assert.equal(sideSentence(link({ peer: null })), `offered to ${C.unnamedServer}`)
})

test('a host answers a pending offer; a core cancels one not accepted and syncs one accepted', () => {
  assert.equal(actionFor(link({ side: 'host', state: 'pending' })), 'answer')
  assert.equal(actionFor(link({ side: 'core', state: 'offered' })), 'cancel')
  assert.equal(actionFor(link({ state: 'linked' })), 'sync')
  assert.equal(actionFor(link({ side: 'host', state: 'linked' })), 'remove')
  assert.equal(actionFor(link({ state: 'declined' })), null)
})

test('a host removes a copy it holds or kept; an ended copy says what becomes of it', () => {
  assert.equal(actionFor(link({ side: 'host', state: 'ended' })), 'remove')
  assert.equal(actionFor(link({ side: 'host', state: 'removed' })), null)
  assert.equal(actionFor(link({ state: 'ending' })), null)
  assert.equal(endNote(link({ state: 'ending', remove_copy: true })), C.endingNote(true))
  assert.match(endNote(link({ state: 'ending', remove_copy: false })) ?? '', /keeps its copy/)
  assert.equal(endNote(link({ side: 'host', state: 'ended' })), C.keptNote)
  assert.equal(endNote(link({ state: 'linked' })), null)
  const rows = [link({ id: 5, side: 'host', state: 'ended' }), link({ id: 6, state: 'ended' }), link({ id: 7, state: 'ending' })]
  assert.deepEqual(openLinks(rows).map(r => r.id), [7, 5], 'a kept copy stays listed for its operator')
  assert.match(publishReason({ reason: 'host_chain_rolled_back' }) ?? '', /--remove-copy/)
})

test('deleting a vault decides about its offered and accepted copies only', () => {
  const rows = [link({ id: 1 }), link({ id: 2, state: 'linked' }), link({ id: 3, state: 'ended' }), link({ id: 4, side: 'host', state: 'linked' })]
  assert.deepEqual(copiesToDecide(rows).map(r => r.id), [1, 2])
})

test('the panel lists open rows newest first', () => {
  const rows = [link({ id: 1 }), link({ id: 3, state: 'cancelled' }), link({ id: 2, state: 'linked' })]
  assert.deepEqual(openLinks(rows).map(r => r.id), [2, 1])
  for (const s of Object.keys(STATE_TEXT)) assert.ok(STATE_TEXT[s as OpaqueLink['state']].label.length > 0)
})

const publish = (over: Partial<NonNullable<OpaqueLink['publish']>> = {}): NonNullable<OpaqueLink['publish']> => ({
  state: 'current',
  reason: null,
  detail: null,
  generation: 3,
  chain_generation: 3,
  published_at: 1_800_000_100,
  objects_sent: 12,
  bytes_sent: 4096,
  objects_held: 12,
  bytes_held: 4096,
  retention: 5,
  incomplete_through: null,
  not_before: null,
  next_attempt_at: null,
  attempts: 0,
  behind_since: null,
  history: 'not_included',
  ...over,
})

test('publishing shows on the core of an accepted copy only, with its reason in words', () => {
  assert.equal(publishOf(link({ state: 'linked', publish: publish() }))?.state, 'current')
  assert.equal(publishOf(link({ state: 'offered', publish: publish() })), null)
  assert.equal(publishOf(link({ side: 'host', state: 'linked', publish: null })), null)
  assert.equal(publishReason(publish({ state: 'behind', reason: 'host_busy' })), C.reasonHostBusy)
  assert.equal(publishReason(publish({ state: 'failed', reason: 'host_chain_diverged' })), C.reasonDiverged)
  assert.equal(publishReason(publish({ state: 'failed', reason: 'object_conflict' })), 'object_conflict', 'any other as its code')
  assert.equal(publishReason(publish()), null)
  for (const s of Object.keys(PUBLISH_TEXT))
    assert.ok(PUBLISH_TEXT[s as keyof typeof PUBLISH_TEXT].label.length > 0)
  assert.equal(incompleteNote(publish()), null)
  assert.match(incompleteNote(publish({ incomplete_through: 2 })) ?? '', /only generation 3 and later are restorable in full/)
  assert.match(incompleteNote(publish({ incomplete_through: 3 })) ?? '', /none it holds is restorable in full/)
  assert.equal(C.generation(2, 5), 'generation 2 of 5')
  assert.equal(C.generation(5, 5), 'generation 5')
})

test('a copy behind shows its next attempt and last error; a failed one waits on a person', () => {
  const behind = publish({ state: 'behind', reason: 'peer_link_down', detail: 'the link to the server is down', next_attempt_at: 1_800_000_200, attempts: 3, behind_since: 1_800_000_000 })
  assert.equal(nextAttemptOf(behind), 1_800_000_200)
  assert.equal(lastErrorOf(behind), 'Last error: the link to the server is down')
  assert.equal(waitsOnPerson(behind), false)
  assert.equal(C.nextAttempt('in 2 minutes', 3), 'next attempt in 2 minutes (3 failed in a row)')
  assert.equal(C.nextAttempt('in 2 minutes', 1), 'next attempt in 2 minutes')
  const failed = publish({ state: 'failed', reason: 'host_copy_missing', detail: 'the server holds no copy', next_attempt_at: null })
  assert.equal(nextAttemptOf(failed), null)
  assert.equal(waitsOnPerson(failed), true)
  assert.equal(publishReason(failed), C.reasonCopyMissing)
  assert.equal(nextAttemptOf(publish({ next_attempt_at: 1_800_000_200 })), null, 'a current copy has nothing due')
  assert.equal(lastErrorOf(publish({ detail: 'old' })), null)
})

test('the copy states the boundary, that the key owner publishes, and that no history is sent', () => {
  assert.match(C.boundary, /never gets the vault’s keys, file names or paths/)
  assert.match(C.description, /publishes the vault’s encrypted files and manifest to it, and again after every change/)
  assert.match(C.acceptBody('vps'), /vps publishes to it/)
  assert.match(C.history, /Version and snapshot history are not included/)
  for (const sentence of allCopy()) assert.doesNotMatch(sentence, /No data flows/, 'data flows now')
  for (const sentence of allCopy()) assert.doesNotMatch(sentence, /sealed vault/i, 'the superseded term')
})
