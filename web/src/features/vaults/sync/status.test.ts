import assert from 'node:assert/strict'
import test from 'node:test'
import { statusReasons } from './status.ts'

const last = (status: string) => ({ latest_event: { status } })

test('a warning says what it is about', () => {
  assert.deepEqual(statusReasons({ overall_status: 'warning', s3_budget_unlimited_legacy: true, error_count_24h: 0, conflict_count_open: 0, ...last('success') }), [
    'No limit is set under Request guardrails, so a run may send any number of requests.',
  ])
  assert.deepEqual(statusReasons({ overall_status: 'warning', error_count_24h: 4, error_count_7d: 9, conflict_count_open: 1 }), ['1 conflict to decide about.', '4 runs failed in 24 hours, the last one succeeded.'])
  assert.deepEqual(statusReasons({ overall_status: 'warning', error_count_24h: 0, failed_ops_24h: 2 }), ['2 operations failed in 24 hours, the last run succeeded.'])
})

test('a stall says why, and that it is over once a run succeeded', () => {
  const stats = { overall_status: 'stalled', stalled_run_count: 6, last_stall_reason: 'S3 request budget exceeded for PUT' }
  assert.deepEqual(statusReasons({ ...stats, ...last('stalled') }), ['It reached this vault’s limit of PUT requests in one run. The limits are under Request guardrails.'])
  assert.deepEqual(statusReasons({ ...stats, ...last('success') }), ['The last run succeeded. 6 earlier runs that stopped are still on record.'])
  assert.deepEqual(statusReasons({ overall_status: 'stalled', stalled_run_count: 0, ...last('success') }), ['The last run succeeded. An earlier one never said that it ended.'])
})

test('an error is told in plain words; a healthy one has nothing to explain', () => {
  assert.deepEqual(statusReasons({ overall_status: 'error', last_error_message: '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Code>AccessDenied</Code></Error>', ...last('error') }), ['S3 GET failed (HTTP 403): AccessDenied'])
  assert.deepEqual(statusReasons({ overall_status: 'healthy', error_count_7d: 2 }), [])
  assert.deepEqual(statusReasons({ overall_status: 'warning' }), [])
})
