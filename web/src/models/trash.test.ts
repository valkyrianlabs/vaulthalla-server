import assert from 'node:assert/strict'
import { test } from 'node:test'
import { causeText, contentText, keepChoices, keepText, keepValue, leftText } from './trash.ts'

test('time left is rounded down and never negative', () => {
  assert.equal(leftText(null), null)
  assert.equal(leftText(0), 'Goes with the next sync')
  assert.equal(leftText(59), 'Under a minute left')
  assert.equal(leftText(3599), '59 minutes left')
  assert.equal(leftText(86399), '23 hours left')
  assert.equal(leftText(2 * 86400 - 1), '47 hours left')
  assert.equal(leftText(7 * 86400 - 1), '6 days left')
})

test('a keep time reads in its own unit', () => {
  assert.equal(keepText(86400), '24 hours')
  assert.equal(keepText(3600), '1 hour')
  assert.equal(keepText(5400), '90 minutes')
  assert.equal(keepText(7 * 86400), '7 days')
})

test('a keep time as config.yaml has it', () => {
  for (const [seconds, value] of [[0, 'off'], [5400, '90m'], [7200, '2h'], [86400, '24h'], [7 * 86400, '7d']] as const)
    assert.equal(keepValue(seconds), value)
})

test('who took a file away', () => {
  assert.equal(causeText({ cause: 'deleted', trashed_by: 'ann' }), 'Deleted by ann')
  assert.equal(causeText({ cause: 'replaced', trashed_by: null }), 'Replaced')
  assert.equal(causeText({ cause: 'sync', trashed_by: null }), 'Removed by sync')
})

test('what a restore takes', () => {
  assert.equal(contentText({ content: 'here', bucket: null, cost: null }), null)
  assert.equal(
    contentText({ content: 'bucket', bucket: 'main', cost: '$0.12' }),
    'Only in the bucket “main”: restoring downloads it, about $0.12',
  )
  assert.match(contentText({ content: 'archived', bucket: 'main', cost: null }) ?? '', /before it opens/)
  assert.equal(contentText({ content: 'managed', bucket: null, cost: null }), 'Its content is with the server in charge of this vault')
})

test('a time set with vh is among the choices', () => {
  const keep = { seconds: 86400, setting_seconds: null, server_seconds: 86400, max_bytes: null, limit_bytes: null, least_seconds: 3600, bucket_seconds: 86400, warning: null, managed_by: null }
  assert.equal(keepChoices(keep)[0].label, '1 hour', 'a vault with a bucket always has a trash')
  assert.equal(keepChoices({ ...keep, least_seconds: 0 })[0].label, 'No trash')
  const own = keepChoices({ ...keep, setting_seconds: 5400 })
  assert.deepEqual(own.slice(0, 2).map(c => c.label), ['1 hour', '90 minutes'])
})
