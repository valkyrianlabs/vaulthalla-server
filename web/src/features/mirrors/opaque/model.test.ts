import { test } from 'node:test'
import assert from 'node:assert/strict'
import { allCopy, OPAQUE_MIRROR_COPY as C } from './copy.ts'
import { copiesToDecide, OPAQUE_OFFER_LABEL } from './links.ts'
import {
  actionFor,
  endNote,
  endPayload,
  incompleteNote,
  lastErrorOf,
  mayEnd,
  nextAttemptOf,
  offerPayload,
  offerVaults,
  openLinks,
  parseRetention,
  PUBLISH_TEXT,
  publishOf,
  publishReason,
  refusalSentence,
  sideSentence,
  STATE_TEXT,
  UNAVAILABLE_TEXT,
  waitsOnPerson,
  whyUnavailable,
  type OpaqueLink,
} from './model.ts'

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
  retain: null,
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
  assert.match(publishReason({ reason: 'host_chain_rolled_back' }) ?? '', /end the copy, remove it there, then offer the vault again/)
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
  assert.match(C.boundary, /never gets the vault’s keys in any form it can use, its file names or paths/)
  assert.match(C.description, /publishes the vault’s encrypted files and manifest to it, and again after every change/)
  assert.match(C.acceptBody('vps'), /vps publishes to it/)
  assert.match(C.history, /Version and snapshot history are not included/)
  for (const sentence of allCopy()) assert.doesNotMatch(sentence, /No data flows/, 'data flows now')
  for (const sentence of allCopy()) assert.doesNotMatch(sentence, /sealed vault/i, 'the superseded term')
})

test('only an accepted copy this server owns the keys of can be ended, and the choice is explicit', () => {
  assert.equal(mayEnd(link({ state: 'linked' })), true)
  assert.equal(mayEnd(link({ state: 'linked', vault_id: null })), true, 'a copy kept after its vault was purged')
  assert.equal(mayEnd(link({ state: 'offered' })), false, 'an offer is cancelled, not ended')
  assert.equal(mayEnd(link({ state: 'ending' })), false)
  assert.equal(mayEnd(link({ side: 'host', state: 'linked' })), false)
  assert.deepEqual(endPayload(link(), 'remove'), { link: 4, remove_copy: true })
  assert.deepEqual(endPayload(link(), 'keep'), { link: 4, remove_copy: false })
  assert.match(C.endRemoveHint('vps'), /vps deletes the copy/)
  assert.match(C.endRemoveHint('vps'), /can’t be undone/)
  assert.match(C.endKeepHint('vps'), /vps keeps the ciphertext, closed/)
  assert.match(C.endKeepHint('vps'), /can’t be offered to vps again/)
  assert.match(C.endBody('vps'), /stops at once/)
  assert.match(C.endBody('vps'), /Ending until vps is told/)
})

const peer = (over: { id?: number; revoked?: boolean; connected?: boolean; features?: string[] | null } = {}) => ({
  id: over.id ?? 2,
  revoked: over.revoked ?? false,
  health: { connected: over.connected ?? true, features: over.features === undefined ? ['opaque_copy'] : over.features },
})
const mirror = (over: Partial<{ vault_id: number; role: string; peer: { id: number } | null; start: { side: string; peer_id: number } | null }> = {}) => ({
  vault_id: 3,
  role: 'core',
  peer: { id: 2 },
  start: null,
  ...over,
})

test('a server is offered a copy only while connected and its hello names the feature', () => {
  assert.equal(whyUnavailable(peer(), 3, [], []), null)
  assert.equal(whyUnavailable(peer({ revoked: true }), 3, [], []), 'revoked')
  assert.equal(whyUnavailable(peer({ connected: false, features: null }), 3, [], []), 'link_down')
  assert.equal(whyUnavailable(peer({ features: [] }), 3, [], []), 'no_feature', 'an older server names no feature')
  assert.equal(whyUnavailable(peer({ features: null }), 3, [], []), 'no_feature')
  for (const why of Object.keys(UNAVAILABLE_TEXT)) assert.ok(UNAVAILABLE_TEXT[why as keyof typeof UNAVAILABLE_TEXT].length > 0)
})

test('a server that holds the vault already is not offered it again', () => {
  const open = link({ state: 'linked', vault_id: 3, peer_id: 2 })
  assert.equal(whyUnavailable(peer(), 3, [open], []), 'holds')
  assert.equal(whyUnavailable(peer(), 3, [link({ state: 'ending', vault_id: 3 })], []), 'holds', 'until the other server is told')
  assert.equal(whyUnavailable(peer(), 3, [link({ state: 'ended', vault_id: 3 })], []), null)
  assert.equal(whyUnavailable(peer(), 9, [open], []), null, 'another vault')
  assert.equal(whyUnavailable(peer({ id: 7 }), 3, [open], []), null, 'another server')
  assert.equal(whyUnavailable(peer(), 3, [link({ side: 'host', state: 'linked', vault_id: 3 })], []), null, 'a copy held here is not ours')
  assert.equal(whyUnavailable(peer(), 3, [], [mirror()]), 'holds', 'mirrored with its keys')
  assert.equal(whyUnavailable(peer(), 3, [], [mirror({ role: 'starting', peer: null, start: { side: 'core', peer_id: 2 } })]), 'holds')
  assert.equal(whyUnavailable(peer(), null, [open], [mirror()]), null, 'no vault chosen yet')
})

test('only this server’s own vaults are offered', () => {
  const vaults = [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }, { id: 5 }]
  const mirrored = [
    mirror({ vault_id: 1, role: 'core' }),
    mirror({ vault_id: 2, role: 'mirror' }),
    mirror({ vault_id: 3, role: 'orphaned' }),
    mirror({ vault_id: 4, role: 'starting', start: { side: 'mirror', peer_id: 2 } }),
    mirror({ vault_id: 5, role: 'detached' }),
  ]
  assert.deepEqual(offerVaults(vaults, mirrored).map(v => v.id), [1, 5])
})

test('the retention is blank or a whole number from 1 to 1000', () => {
  assert.deepEqual(parseRetention(''), { ok: true, value: undefined })
  assert.deepEqual(parseRetention('  '), { ok: true, value: undefined })
  assert.deepEqual(parseRetention('5'), { ok: true, value: 5 })
  assert.deepEqual(parseRetention(' 1000 '), { ok: true, value: 1000 })
  for (const bad of ['0', '1001', '2.5', '-1', 'five', '1e3', '00000'])
    assert.deepEqual(parseRetention(bad), { ok: false }, bad)
  assert.deepEqual(offerPayload(3, 2, undefined), { vault_id: 3, peer: '2' })
  assert.deepEqual(offerPayload(3, 2, 12), { vault_id: 3, peer: '2', retention: 12 })
})

test('typed refusals read as the console’s sentences; others keep the server’s', () => {
  assert.equal(refusalSentence('opaque_not_supported'), C.refused.opaque_not_supported)
  assert.equal(refusalSentence('opaque_bucket_only_files'), C.refused.opaque_bucket_only_files)
  assert.match(refusalSentence('opaque_offer_open') ?? '', /cancel it/)
  assert.match(refusalSentence('opaque_offer_open', 'host') ?? '', /decline it/)
  assert.equal(refusalSentence('denied'), null)
  assert.equal(refusalSentence('something_new'), null)
  assert.equal(refusalSentence(undefined), null)
  // Every typed refusal of the opaque commands the console sends has words (the ws contract's refusal kinds).
  for (const code of [
    'opaque_not_key_owner', 'vault_pending_deletion', 'vault_unavailable', 'opaque_already_held', 'legacy_content',
    'opaque_bucket_only_files', 'peer_not_linked', 'peer_link_down', 'opaque_not_supported', 'opaque_offer_not_pending',
    'opaque_fingerprint_mismatch', 'opaque_vault_exists', 'opaque_no_space', 'opaque_copy_held', 'opaque_offer_finished',
    'opaque_offer_open', 'opaque_copy_ending', 'opaque_copy_ended', 'opaque_copy_not_held', 'opaque_vault_busy',
    'opaque_not_linked',
  ])
    assert.ok(refusalSentence(code), code)
})

test('the offer states the boundary before anything is sent, without overclaiming', () => {
  assert.equal(C.offerOpen, OPAQUE_OFFER_LABEL, 'the route’s trigger label is part of the copy')
  const holds = C.offerHolds.join(' ')
  for (const fact of [/encrypted files/, /encrypted manifest/, /display name/, /total size and object counts/, /each object’s size/, /tell that a file changed/, /key version numbers/, /when changes happen/, /recovery envelopes/, /useless without your recovery kit/, /node id and key fingerprint/])
    assert.match(holds, fact)
  const never = C.offerNever.join(' ')
  assert.match(never, /keys, in any form it can use/)
  assert.match(never, /names, paths or contents/)
  assert.match(C.offerHistory, /not part of a copy/)
})

test('every sentence is plain: no command names, flags, codes or config names', () => {
  const templates = [
    C.endTitle('Finance'), C.endBody('vps'), C.endLegend('vps'), C.endRemoveHint('vps'), C.endKeepHint('vps'),
    C.endStarted('Finance'), C.offered('Finance', 'vps'), C.offerHoldsTitle('vps'), C.offerNeverTitle('vps'),
    C.offerUnavailable('vps'), C.removeBody('vps'), C.acceptBody('vps'),
    ...Object.values(STATE_TEXT).map(s => s.label),
    ...Object.values(UNAVAILABLE_TEXT),
    ...['host_busy', 'peer_link_down', 'host_unreachable', 'nothing_published', 'content_changed', 'generation_refused', 'publish_error', 'host_copy_missing', 'peer_revoked', 'host_chain_rolled_back', 'host_chain_diverged'].map(r => publishReason({ reason: r }) ?? ''),
  ]
  for (const text of [...allCopy(), ...templates]) {
    assert.doesNotMatch(text, /\b(mirror|peer|vault)\.[a-z_]+/i, text)
    assert.doesNotMatch(text, /(^|\s)--[a-z]/, text)
    assert.doesNotMatch(text, /\bvh\s/, text)
    assert.doesNotMatch(text, /\b[a-z]+_[a-z_]+\b/, text)
    assert.doesNotMatch(text, /config\.yaml|zero[- ]knowledge|cannot learn/i, text)
  }
})
