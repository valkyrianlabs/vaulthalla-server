import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classify, readState } from './outcome.ts'

test('known states pass through; anything else is closed, never open', () => {
  for (const state of ['open', 'sealed', 'collected', 'revoked', 'expired', 'lost']) assert.equal(readState(state), state)
  assert.equal(readState('OPEN'), 'unknown')
  assert.equal(readState(undefined), 'unknown')
  assert.equal(readState(1), 'unknown')
})

test('the core refusal codes map onto what the page does next', () => {
  // As WsError carries them: a generic code gives its kind, a lockbox_* code arrives as needs_confirmation + code.
  assert.deepEqual(classify({ kind: 'not_found', code: 'not_found', message: 'No such lockbox' }), { kind: 'not_found' })
  assert.deepEqual(classify({ kind: 'needs_confirmation', code: 'lockbox_closed', message: 'This lockbox is sealed' }), {
    kind: 'closed',
  })
  assert.deepEqual(classify({ kind: 'needs_confirmation', code: 'lockbox_envelope_invalid', message: 'Invalid lockbox envelope: not base64' }), {
    kind: 'refused',
    message: 'The server could not accept the sealed answer for this request.',
  })
  assert.deepEqual(classify({ kind: 'needs_confirmation', code: 'lockbox_disabled', message: 'Lockbox is turned off on this server' }), {
    kind: 'refused',
    message: 'Lockbox requests are turned off on this server.',
  })
  assert.deepEqual(classify({ kind: 'invalid', code: 'invalid', message: 'Missing required field: envelope' }), {
    kind: 'refused',
    message: 'Missing required field: envelope',
  })
  assert.deepEqual(classify({ kind: 'timeout', message: 'no answer' }), { kind: 'unconfirmed' })
  assert.deepEqual(classify({ kind: 'disconnected', message: 'lost' }), { kind: 'unconfirmed' })
  assert.deepEqual(classify(null), { kind: 'refused', message: 'The server refused the request' })
})

test('rate limits are read from the limiter sentence (an ERROR without a code)', () => {
  assert.deepEqual(classify({ kind: 'error', message: 'Rate limit exceeded. Try again in 42s.' }), { kind: 'rate_limited', retryAfter: 42 })
  assert.deepEqual(classify({ kind: 'error', message: 'Rate limit exceeded.' }), { kind: 'rate_limited', retryAfter: null })
  // A coded refusal is never mistaken for one, whatever its text says.
  assert.deepEqual(classify({ kind: 'needs_confirmation', code: 'lockbox_closed', message: 'rate limit' }), { kind: 'closed' })
})
