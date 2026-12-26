import { test } from 'node:test'
import assert from 'node:assert/strict'
import { defaultLinkEnd, localDateTime } from './expiry.ts'

test('a new link starts with an end date 30 days from now, at the same time of day', () => {
  assert.equal(defaultLinkEnd(new Date(2026, 0, 5, 9, 7)), '2026-02-04T09:07')
  assert.equal(defaultLinkEnd(new Date(2026, 11, 26, 23, 59, 40)), '2027-01-25T23:59')
})

test('the clock change in between does not move the time of day', () => {
  assert.equal(defaultLinkEnd(new Date(2026, 2, 1, 12, 0)), '2026-03-31T12:00')
  assert.equal(defaultLinkEnd(new Date(2026, 9, 20, 12, 0)), '2026-11-19T12:00')
})

test('the input gives back the moment it was given', () => {
  const now = new Date(2026, 5, 1, 8, 30)
  assert.equal(new Date(localDateTime(now)).getTime(), now.getTime())
})
