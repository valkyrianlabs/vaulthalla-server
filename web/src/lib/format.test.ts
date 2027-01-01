import assert from 'node:assert/strict'
import test from 'node:test'
import { DASH, formatRelative, neverHappened } from './format.ts'

const now = Date.parse('2026-12-31T12:00:00Z')

test('a time of zero never happened, however it is written', () => {
  for (const zero of [0, '0', 3, 3000, '1970-01-01T00:00:00Z', '1970-01-01T00:00:03.000Z', new Date(0)]) {
    assert.equal(formatRelative(zero, DASH, now), 'never', String(zero))
    assert.equal(neverHappened(zero), true)
  }
})

test('a time that isn’t known is not "never"', () => {
  for (const unknown of [null, undefined, '', 'soon', Number.NaN]) {
    assert.equal(formatRelative(unknown, DASH, now), DASH)
    assert.equal(formatRelative(unknown, 'not yet', now), 'not yet')
    assert.equal(neverHappened(unknown), false)
  }
})

test('real times, old ones too, are told from now', () => {
  assert.equal(formatRelative(now / 1000 - 3 * 3600, DASH, now), '3 hours ago')
  assert.equal(formatRelative(now - 4000, DASH, now), 'just now')
  assert.equal(formatRelative('2027-01-02T12:00:00Z', DASH, now), 'in 2 days')
  assert.equal(formatRelative('1994-12-24T18:00:00Z', DASH, now), '32 years ago')
})
