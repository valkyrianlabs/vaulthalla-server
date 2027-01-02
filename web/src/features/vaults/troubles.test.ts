import { test } from 'node:test'
import assert from 'node:assert/strict'
import { syncTrouble } from './troubles.ts'

test('a vault whose syncs fail is in trouble, with the reason in plain words where the server gives it', () => {
  const failing = syncTrouble({ state: 'failing', since: 1_767_225_600, reason: '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>' })
  assert.deepEqual([failing?.word, failing?.tone, failing?.why, failing?.finding], ['Sync failing', 'danger', 'S3 GET failed (HTTP 403): Access Denied', 'system.storage.sync_failing'])
  assert.match(failing?.since ?? '', /^Since .*\d/)
  const stalling = syncTrouble({ state: 'stalling', since: null, reason: null })
  assert.deepEqual(stalling, { word: 'Sync stops early', tone: 'warn', since: null, why: null, finding: 'system.storage.sync_stalling' })
})

test('a vault that syncs, one nothing is known of, and one of an older server are in none', () => {
  for (const state of ['ok', 'unknown'] as const) assert.equal(syncTrouble({ state, since: null, reason: null }), null)
  assert.equal(syncTrouble(undefined), null)
})

test('with the failure as data, its sentence is told and not the log\u2019s line', () => {
  const failure = { stage: 'listing', stage_words: 'listing the bucket', code: 'net.certificate', words: 'The provider\u2019s certificate isn\u2019t trusted here.', cause: 'deployment_dependency', cause_words: 'Something this server depends on', retryable: false, upstream: null, detail: null, docs: '/x' } as const
  const reason = 'S3 GET failed for .vaulthalla/root: SSL peer certificate or SSH remote key was not OK'
  assert.equal(syncTrouble({ state: 'failing', since: null, reason, failure })?.why, failure.words)
  assert.equal(syncTrouble({ state: 'failing', since: null, reason, failure: { ...failure, code: 'unknown' } })?.why, reason, 'one without a name is told by its message')
  assert.match(syncTrouble({ state: 'stalling', since: null, reason: 'S3 request budget exceeded for PUT', failure: { ...failure, code: 'budget.requests' } })?.why ?? '', /limit of PUT requests/, 'which kind, and where to change it')
})
