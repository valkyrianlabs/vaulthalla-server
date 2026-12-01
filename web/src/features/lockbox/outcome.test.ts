import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classify, readState } from './outcome.ts'

test('known states pass through; anything else is closed, never open', () => {
  for (const state of ['open', 'sealed', 'collected', 'revoked', 'expired', 'lost']) assert.equal(readState(state), state)
  assert.equal(readState('OPEN'), 'unknown')
  assert.equal(readState(undefined), 'unknown')
  assert.equal(readState(1), 'unknown')
})

test('refusals map onto what the page does next', () => {
  assert.deepEqual(classify({ kind: 'not_found', code: 'not_found', message: 'No such lockbox' }), { kind: 'not_found' })
  assert.deepEqual(classify({ kind: 'conflict', code: 'conflict', message: 'Already sealed' }), { kind: 'closed' })
  assert.deepEqual(classify({ kind: 'timeout', message: 'no answer' }), { kind: 'unconfirmed' })
  assert.deepEqual(classify({ kind: 'disconnected', message: 'lost' }), { kind: 'unconfirmed' })
  assert.deepEqual(classify({ kind: 'invalid', code: 'invalid', message: 'Envelope template hash mismatch' }), {
    kind: 'refused',
    message: 'Envelope template hash mismatch',
  })
  assert.deepEqual(classify(null), { kind: 'refused', message: 'The server refused the request' })
})

test('rate limits are read from a code or from the limiter sentence', () => {
  assert.deepEqual(classify({ kind: 'error', message: 'Rate limit exceeded. Try again in 42s.' }), { kind: 'rate_limited', retryAfter: 42 })
  assert.deepEqual(classify({ kind: 'needs_confirmation', code: 'rate_limited', message: 'Slow down', data: { retry_after: 7.2 } }), {
    kind: 'rate_limited',
    retryAfter: 8,
  })
  assert.deepEqual(classify({ kind: 'error', code: 'rate_limited', message: 'Slow down' }), { kind: 'rate_limited', retryAfter: null })
})
