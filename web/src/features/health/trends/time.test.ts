import assert from 'node:assert/strict'
import test from 'node:test'
import { coverageOf, readingAt, summaryOf, timeTicks } from './time.ts'

const every = (step: number, n: number, from = 0) => Array.from({ length: n }, (_, i) => ({ t: from + i * step, v: i }))

test('ticks are round moments of the viewer’s day, and no more than fit', () => {
  const start = new Date(2026, 11, 30, 16, 31).getTime() / 1000
  const day = timeTicks(start, start + 86_400, 9)
  assert.ok(day.length > 5 && day.length <= 9)
  assert.ok(day.every(({ at }) => new Date(at * 1000).getMinutes() === 0 && new Date(at * 1000).getHours() % 3 === 0))
  assert.deepEqual(day.filter(t => t.day).map(({ at }) => new Date(at * 1000).getHours()), [0])
  const month = timeTicks(start - 29 * 86_400, start + 86_400, 9)
  assert.ok(month.length > 3 && month.length <= 9 && month.every(t => t.day && new Date(t.at * 1000).getHours() === 0))
  assert.deepEqual(timeTicks(5, 5, 4), [])
})

test('a silence is a gap, a late start is said as one, and the end counts', () => {
  const points = [...every(300, 10, 3000), ...every(300, 10, 12_000)]
  assert.deepEqual(coverageOf(points, [0, 14_800]), { since: 3000, gaps: [{ from: 5700, to: 12_000 }] })
  assert.deepEqual(coverageOf(points, [3000, 20_000]).gaps[1], { from: 14_700, to: 20_000 })
  assert.deepEqual(coverageOf([], [0, 10]), { since: null, gaps: [] })
  // The bar of the last half hour says something of all of it.
  assert.deepEqual(coverageOf([{ t: 900, v: 1, from: 0, to: 1800 }], [0, 1800]).gaps, [])
})

test('the crosshair reads the nearest sample, and nothing inside a gap', () => {
  const points = [...every(300, 10), ...every(300, 10, 12_000)]
  assert.equal(readingAt(points, 310)?.t, 300)
  assert.equal(readingAt(points, 7000), null)
  assert.equal(readingAt([], 0), null)
})

test('lowest, highest, average and last', () => {
  const s = summaryOf([{ t: 1, v: 4 }, { t: 2, v: 1 }, { t: 3, v: 7 }])!
  assert.deepEqual([s.lowest.t, s.highest.t, s.average, s.last.v, s.count], [2, 3, 4, 7, 3])
  assert.equal(summaryOf([]), null)
})
