import assert from 'node:assert/strict'
import test from 'node:test'
import { formatBytes } from '../../../lib/format.ts'
import { niceMax } from './axis.ts'

const labels = (max: number, unit: string) => [0, niceMax(max, unit) / 2, niceMax(max, unit)].map(v => formatBytes(v))

test('bytes that are all zero, or only a few, have three different labels', () => {
  assert.deepEqual(labels(0, 'bytes'), ['0 B', '1 B', '2 B'])
  for (const max of [0, 1, 2, 3, 7, 11]) for (const unit of ['bytes', 'bytes/s']) assert.equal(new Set(labels(max, unit)).size, 3, `${max} ${unit}`)
})

test('the scale of anything larger is what it was', () => {
  assert.equal(niceMax(15.6e6, 'bytes'), 20e6)
  assert.equal(niceMax(0, 'count'), 2)
  assert.equal(niceMax(8, 'count'), 10)
  assert.equal(niceMax(0, 'ratio'), 1)
  assert.equal(niceMax(0, 'ms'), 1)
})
