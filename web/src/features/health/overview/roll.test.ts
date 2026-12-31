import assert from 'node:assert/strict'
import test from 'node:test'
import { rollParts } from './roll.ts'

const rolled = (was: string, now: string) => rollParts(was, now)?.parts.filter(p => p.was !== null).map(p => [p.was, p.text])

test('only the digits that differ roll, in the direction of the value', () => {
  assert.deepEqual(rolled('6 sessions', '7 sessions'), [['6', '7']])
  assert.equal(rollParts('6 sessions', '7 sessions')?.up, true)
  assert.equal(rollParts('7.5 ms', '6.5 ms')?.up, false)
  assert.deepEqual(rolled('124 ms', '134 ms'), [['2', '3']])
})

test('the text is whole, also where a number grows a digit', () => {
  const roll = rollParts('9 of 100 connections', '10 of 100 connections')
  assert.equal(roll?.parts.map(p => p.text).join(''), '10 of 100 connections')
  assert.deepEqual(roll?.parts.filter(p => p.was !== null), [{ text: '1', was: '' }, { text: '0', was: '9' }])
})

test('another sentence does not roll, and neither does the same one', () => {
  assert.equal(rollParts('Nothing failed', '3 failed'), null)
  assert.equal(rollParts('3 failed', '3 failed'), null)
})
