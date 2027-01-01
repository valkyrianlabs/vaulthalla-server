import assert from 'node:assert/strict'
import test from 'node:test'
import { layoutOf, pinsOf, toggled } from './pins.ts'

test('pins are read back in their order, and at most three', () => {
  assert.deepEqual(pinsOf(layoutOf(['a', 'b'])), ['a', 'b'])
  assert.deepEqual(pinsOf({ cards: [{ id: 'b', variant: 'trend', order: 2 }, { id: 'a', variant: 'trend', order: 1 }] }), ['a', 'b'])
  assert.deepEqual(pinsOf(layoutOf(['a', 'b', 'c', 'd'])), ['a', 'b', 'c'])
})

test('a card layout from before is no pin', () => {
  assert.deepEqual(pinsOf({ cards: [{ id: 'system.health', size: '4x1', variant: 'hero', visible: true, order: 0 }] }), [])
  assert.deepEqual(pinsOf(undefined), [])
  assert.deepEqual(pinsOf({ cards: 'x' }), [])
})

test('a fourth pin is refused, not swapped in', () => {
  const full = ['a', 'b', 'c']
  assert.equal(toggled(full, 'd'), full)
  assert.deepEqual(toggled(full, 'b'), ['a', 'c'])
  assert.deepEqual(toggled(['a'], 'b'), ['a', 'b'])
})
