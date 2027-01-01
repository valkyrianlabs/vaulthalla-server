import assert from 'node:assert/strict'
import test from 'node:test'
import { amountText, dayMarks, lengthText, reasonOf, runIn, runLabel, runState, tallies, type SyncRun } from './model.ts'

const T = new Date(2026, 11, 20, 12).getTime() / 1000
const run = (over: Partial<SyncRun> = {}): SyncRun => ({
  id: 1, run_uuid: 'u', remote_id: 1, status: 'success', trigger: 'schedule', retry_attempt: 0, started_at: T, ended_at: T + 42, heartbeat_at: T + 40, duration_seconds: 42,
  num_ops_total: 0, num_failed_ops: 0, num_conflicts: 0, bytes_up: 0, bytes_down: 0, error_code: null, error_message: null, stall_reason: null, ...over,
})
const going = (over: Partial<SyncRun> = {}) => run({ status: 'running', ended_at: null, duration_seconds: null, ...over })

test('a run that gave no sign of life for long isn’t running', () => {
  assert.equal(runState(going({ heartbeat_at: T + 1000 }), T + 1100), 'running')
  assert.equal(runState(going({ heartbeat_at: T + 1000 }), T + 1400), 'silent')
  assert.match(lengthText(going({ heartbeat_at: T + 1000 }), T + 1400)!, /^no sign of life since /)
  // Without any sign, its start is the last one; a pending one can be left behind as well.
  assert.equal(runState(going({ heartbeat_at: null }), T + 60), 'running')
  assert.equal(runState(going({ status: 'pending', heartbeat_at: null }), T + 9000), 'silent')
  // One that ended is what it ended as, however old.
  assert.equal(runState(run(), T + 1e6), 'success')
})

test('how long and how much', () => {
  assert.equal(lengthText(run(), T), '42 s')
  assert.equal(lengthText(run({ duration_seconds: 0 }), T), 'less than a second')
  assert.equal(lengthText(going({ heartbeat_at: T + 119 }), T + 120), 'for 2 min so far')
  assert.equal(amountText(run()), 'no operations')
  assert.equal(amountText(run({ num_ops_total: 1, bytes_down: 2000, num_failed_ops: 1, num_conflicts: 2 })), '1 operation, 2 kB received, 1 failed, 2 conflicts')
})

test('a run the server left in the middle has no length and no amount', () => {
  const cut = run({ status: 'cancelled', stall_reason: 'The server stopped during this run.', ended_at: T, duration_seconds: 0 })
  assert.equal(lengthText(cut, T + 60), null)
  assert.equal(amountText(cut), '')
  assert.match(runLabel(cut, T + 60), /^Cancelled, [^.]*[AP]M, The server stopped during this run\.$/)
  // One that was cancelled while the server went on was counted.
  assert.equal(amountText(run({ status: 'cancelled', stall_reason: 'paused' })), 'no operations')
})

test('the error in the server’s words, the message first', () => {
  assert.equal(reasonOf(run({ error_code: 'X', error_message: 'It broke' })), 'It broke')
  assert.equal(reasonOf(run({ error_code: 'X', stall_reason: 'Over budget' })), 'Over budget')
  assert.equal(reasonOf(run({ error_code: 'X' })), 'X')
  assert.match(runLabel(run({ status: 'error', error_message: 'It broke' }), T), /^Failed, .*, 42 s, no operations, It broke$/)
})

test('a day is named at its oldest mark, where there is room', () => {
  const day = 86_400
  const runs = [T, T - 1, T - 2, T - day, T - 2 * day, T - 2 * day - 1, T - 2 * day - 2].map((started_at, i) => run({ id: 10 - i, started_at }))
  assert.deepEqual([...dayMarks(runs)], [8, 4])
})

test('counts by state, and the run in the address', () => {
  assert.deepEqual(tallies([run(), run(), going({ heartbeat_at: T })], T + 9999), [{ state: 'success', count: 2 }, { state: 'silent', count: 1 }])
  assert.equal(runIn(new URLSearchParams('run=12')), 12)
  for (const bad of ['', 'run=', 'run=0', 'run=-1', 'run=1e9', 'run=x']) assert.equal(runIn(new URLSearchParams(bad)), null)
})

test('a run stopped by a limit of requests says which, where it is set, and not that it did nothing', () => {
  const stopped = run({ status: 'stalled', stall_reason: 'S3 request budget exceeded for PUT' })
  assert.equal(reasonOf(stopped), 'It reached this vault’s limit of PUT requests in one run. The limits are under Request guardrails.')
  assert.equal(amountText(stopped), '')
  assert.equal(amountText(run({ status: 'stalled', num_ops_total: 2 })), '2 operations')
  assert.equal(reasonOf(run({ stall_reason: 'S3 price budget exceeded for run' })), 'S3 price budget exceeded for run')
})
