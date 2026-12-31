import assert from 'node:assert/strict'
import test from 'node:test'
import { resolvedSince, withResolved } from './resolved.ts'

const f = (cls: string, state = 'active', subject = '') => ({ class: cls, subject, state })

test('only what is raised no more has resolved; silencing it is not that', () => {
  assert.deepEqual(resolvedSince([f('a'), f('b'), f('c')], [f('a'), f('b', 'silenced')]), [{ finding: f('c'), index: 2 }])
  assert.deepEqual(resolvedSince([f('a')], [f('a', 'acknowledged')]), [])
  assert.equal(resolvedSince([f('a', 'active', 'vault:1')], [f('a', 'active', 'vault:2')]).length, 1)
})

test('one that cleared stays in its place, unless it is back', () => {
  const cleared = { finding: f('b'), index: 1 }
  assert.deepEqual(withResolved([f('a'), f('c')], [cleared]).map(s => [s.key, s.resolved !== null]), [['a', false], ['b', true], ['c', false]])
  assert.deepEqual(withResolved([f('b')], [cleared]).map(s => s.resolved), [null])
  assert.equal(withResolved([] as ReturnType<typeof f>[], [cleared]).length, 1)
})
