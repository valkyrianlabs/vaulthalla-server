import assert from 'node:assert/strict'
import test from 'node:test'
import { bandRuns, reachOf } from './band.ts'

const p = (t: number, v: number, min: number | null = null, max: number | null = null) => ({ t, v, min, avg: null, max })

test('the band covers only the points that have a range, and breaks where the line does', () => {
  const runs = bandRuns([p(0, 5), p(300, 5), p(600, 5, 1, 9), p(900, 5, 2, 8), p(1200, 5), p(1500, 5, 3, 7), p(1800, 5, 3, 7), p(9000, 5, 0, 99), p(9300, 5, 4, 6)])
  assert.deepEqual(runs.map(run => run.map(r => r.t)), [[600, 900], [1500, 1800], [9000, 9300]])
})

test('what must fit into the chart; nothing without a band', () => {
  assert.deepEqual(reachOf([p(0, 5, 1, 9), p(300, 5, 2, 12)]), [1, 12])
  assert.equal(reachOf([p(0, 5), p(300, 5)]), undefined)
  assert.equal(reachOf([{ t: 0, v: 5 }, { t: 300, v: 5 }]), undefined)
})
