import assert from 'node:assert/strict'
import { test } from 'node:test'
import { sparkRuns, sparkShape, type SparkPoint } from './sparklineShape.ts'

const every = (step: number, values: (number | null)[]): SparkPoint[] => values.map((value, i) => ({ at: i * step, value }))
const lengths = (points: SparkPoint[], gapAfter?: number) => sparkRuns(points, gapAfter).map(run => run.length)
const box = { width: 104, height: 24 }

test('a null value is a gap', () => {
  assert.deepEqual(lengths(every(60, [1, 2, null, 4, 5, 6])), [2, 3])
  assert.deepEqual(lengths(every(60, [null, 1, 2, null, null])), [2])
  assert.deepEqual(lengths(every(60, [1, NaN, 3])), [1, 1])
})

test('samples that were never taken are a gap, a late one is not', () => {
  const at = (...times: number[]) => times.map(t => ({ at: t, value: 1 }))
  assert.deepEqual(lengths(at(0, 60, 120, 600, 660)), [3, 2])
  assert.deepEqual(lengths(at(0, 60, 180, 240)), [4])
  assert.deepEqual(lengths(at(0, 60, 180, 240), 90), [2, 2])
})

test('sorts by time first', () => {
  assert.deepEqual(sparkRuns([{ at: 2, value: 20 }, { at: 1, value: 10 }])[0].map(p => p.value), [10, 20])
})

test('one path per run, never across a gap', () => {
  const { lines, dots } = sparkShape(every(1, [0, 10, null, 10, 0]), box)
  assert.deepEqual(lines, ['M2,22L27,2', 'M77,2L102,22'])
  assert.deepEqual(dots, [])
})

test('a sample alone between gaps is a dot', () => {
  const { lines, dots } = sparkShape(every(1, [0, 0, null, 10, null]), box)
  assert.equal(lines.length, 1)
  assert.deepEqual(dots, [{ x: 77, y: 2 }])
})

test('the band closes around each run and sets the scale', () => {
  const { bands, lines } = sparkShape([{ at: 0, value: 5, min: 0, max: 10 }, { at: 1, value: 5, min: 5, max: 5 }], box)
  assert.deepEqual(bands, ['M2,2L102,12L102,12L2,22Z'])
  assert.deepEqual(lines, ['M2,12L102,12'])
  assert.deepEqual(sparkShape(every(1, [1, 2]), box).bands, [])
})

test('a flat series, a single sample and none at all', () => {
  assert.deepEqual(sparkShape(every(1, [7, 7]), box).lines, ['M2,12L102,12'])
  assert.deepEqual(sparkShape([{ at: 5, value: 7 }], box), { lines: [], bands: [], dots: [{ x: 52, y: 12 }], last: { x: 52, y: 12 } })
  for (const points of [[], every(1, [null, null])]) assert.deepEqual(sparkShape(points, box), { lines: [], bands: [], dots: [], last: null })
})

test('the window and the scale can be fixed', () => {
  assert.deepEqual(sparkShape(every(1, [0, 5]), { ...box, span: [0, 2], domain: [0, 10] }).lines, ['M2,22L52,12'])
})
