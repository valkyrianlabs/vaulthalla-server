import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseLockboxHash } from '../lockbox/link.ts'
import {
  STATE_LABEL,
  actionsFor,
  clientMessage,
  lockboxLink,
  openerText,
  readChanged,
  stateText,
  type LockboxState,
} from './model.ts'

const TOKEN = `vhl_7d3c1b2a-4e5f-4a6b-8c7d-9e0f1a2b3c4d_${'abcdefghjkmnpqrstvwxyz0123456789'.repeat(2).slice(0, 52)}`
const KEY = new Uint8Array(65).map((_, i) => (i === 0 ? 4 : i))

test('the link is the origin, the server path and the key, and the public page reads it back', () => {
  const link = lockboxLink('https://vault.example.com', `/lockbox#${TOKEN}`, KEY)
  assert.ok(link.startsWith(`https://vault.example.com/lockbox#${TOKEN}.`))
  const parsed = parseLockboxHash(new URL(link).hash)
  assert.ok(parsed)
  assert.equal(parsed.token, TOKEN)
  assert.deepEqual(parsed.recipientKey, KEY)
  assert.throws(() => lockboxLink('https://vault.example.com', `/share/${TOKEN}`, KEY))
})

test('row actions by state, owner and manage_all', () => {
  const all: LockboxState[] = ['open', 'sealed', 'collected', 'revoked', 'expired', 'lost']
  const mine = (state: LockboxState, opener: 'console' | 'device' = 'console') =>
    actionsFor({ state, opener_kind: opener }, { mine: true, manageAll: false })
  assert.deepEqual(mine('open'), ['revoke'])
  assert.deepEqual(mine('sealed'), ['open', 'revoke'])
  assert.deepEqual(mine('sealed', 'device'), ['revoke'])
  assert.deepEqual(mine('collected'), ['delete'])
  assert.deepEqual(mine('revoked'), ['delete'])
  assert.deepEqual(mine('expired'), ['send_again', 'delete'])
  assert.deepEqual(mine('lost'), ['send_again', 'delete'])
  // manage_all on someone else's: cancel and delete, never open or send again.
  for (const state of all) {
    const actions = actionsFor({ state, opener_kind: 'console' }, { mine: false, manageAll: true })
    assert.ok(!actions.includes('open') && !actions.includes('send_again'), state)
  }
  assert.deepEqual(actionsFor({ state: 'sealed', opener_kind: 'console' }, { mine: false, manageAll: true }), [
    'revoke',
  ])
  assert.deepEqual(actionsFor({ state: 'sealed', opener_kind: 'console' }, { mine: false, manageAll: false }), [])
})

test('every state has a label and a sentence; device lockboxes name their device', () => {
  for (const state of ['open', 'sealed', 'collected', 'revoked', 'expired', 'lost'] as LockboxState[]) {
    assert.ok(STATE_LABEL[state])
    assert.ok(stateText({ state, sealed_at: null, opener_kind: 'console' }, 'This console').endsWith('.'))
  }
  assert.match(
    stateText({ state: 'sealed', sealed_at: 1, opener_kind: 'device' }, 'Cooper’s MacBook'),
    /Vaulthalla Desktop on Cooper’s MacBook/,
  )
  assert.notEqual(
    stateText({ state: 'expired', sealed_at: 1, opener_kind: 'console' }, ''),
    stateText({ state: 'expired', sealed_at: null, opener_kind: 'console' }, ''),
  )
  const names = new Map([[3, 'Studio']])
  assert.equal(openerText({ opener_kind: 'console', opener_device_id: null }, names), 'This console')
  assert.equal(openerText({ opener_kind: 'device', opener_device_id: 3 }, names), 'Studio')
  assert.equal(openerText({ opener_kind: 'device', opener_device_id: 9 }, names), 'A paired device')
})

test('the client message carries the link, who asks and the expiry', () => {
  const text = clientMessage({
    link: 'https://x/lockbox#t.k',
    title: 'Wi-Fi',
    from: 'Ops at Example',
    expires: 'Dec 8, 2026',
  })
  assert.match(text, /^Ops at Example would like you to send "Wi-Fi"/)
  assert.ok(text.includes('\nhttps://x/lockbox#t.k\n'))
  assert.match(text, /expires Dec 8, 2026\.$/)
  assert.match(clientMessage({ link: 'l', title: 't', from: '', expires: 'e' }), /^I would like/)
})

test('lockbox.changed pushes are read strictly', () => {
  assert.deepEqual(readChanged({ command: 'lockbox.changed', data: { lockbox_id: 'a', state: 'sealed' } }), {
    id: 'a',
    state: 'sealed',
  })
  assert.equal(readChanged({ command: 'health.changed', data: {} }), null)
  assert.equal(readChanged({ command: 'lockbox.changed' }), null)
})
