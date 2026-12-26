import assert from 'node:assert/strict'
import { test } from 'node:test'
import { causeText, contentText, deletedText, keepChoices, keepText, leftText } from './trash.ts'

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

test('what the question before deleting promises', () => {
  assert.match(deletedText({ seconds: 86400, managed_by: null }), /for 24 hours/)
  assert.match(deletedText({ seconds: 0, managed_by: null }), /can’t be undone/)
  assert.match(deletedText({ seconds: 86400, managed_by: 'north' }), /in charge/)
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
  assert.equal(contentText({ content: 'gone', bucket: null, cost: null }), 'Its content is gone')
})

test('a vault whose sync replaces files can’t go below an hour', () => {
  const keep = { seconds: 86400, setting_seconds: null, server_seconds: 86400, least_seconds: 3600, warning: null, managed_by: null }
  assert.equal(keepChoices(keep)[0].label, '1 hour')
  assert.equal(keepChoices({ ...keep, least_seconds: 0 })[0].label, 'No trash')
  const own = keepChoices({ ...keep, setting_seconds: 5400 })
  assert.deepEqual(own.slice(0, 2).map(c => c.label), ['1 hour', '90 minutes'])
})
