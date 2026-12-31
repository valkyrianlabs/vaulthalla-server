import assert from 'node:assert/strict'
import { test } from 'node:test'
import { HEALTH_STATES, HEALTH_TONE, HEALTH_WORD, healthState } from './healthState.ts'

test('every state has its own word and its own tone', () => {
  assert.deepEqual(HEALTH_STATES.map(s => HEALTH_WORD[s]), ['Healthy', 'Idle', 'Warning', 'Critical', 'Unknown'])
  assert.equal(new Set(HEALTH_STATES.map(s => HEALTH_TONE[s])).size, HEALTH_STATES.length)
})

test('takes the states and the backend’s "error"', () => {
  for (const state of HEALTH_STATES) assert.equal(healthState(state), state)
  assert.equal(healthState('error'), 'critical')
})

test('what it does not know is never healthy', () => {
  for (const reported of [null, undefined, '', 'info', 'unavailable', 'Healthy', 'toString']) assert.equal(healthState(reported), 'unknown', String(reported))
})
