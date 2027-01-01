import assert from 'node:assert/strict'
import test from 'node:test'
import { parseTrends, readingOf, sparkDomain } from './series.ts'
import { trendFor } from './find.ts'

const pts = (...v: number[]) => v.map((value, i) => ({ created_at: 1000 + i * 300, value }))
const day = parseTrends({
  checked_at: 5000,
  series: [
    { key: 'db_connections_total', label: 'DB connections', unit: 'count', points: pts(8, 10) },
    { key: 'db_connection_pressure', label: 'DB pressure', unit: 'ratio', points: pts(0.08, 0.1) },
    { key: 'operations_failed_24h', label: 'Failed', unit: 'count', points: [{ created_at: 1, value: null }, { created_at: 2, value: 1 }] },
  ],
})

test('samples without a value are left out', () => {
  assert.equal(day.until, 5000)
  assert.deepEqual(day.series.get('operations_failed_24h')?.points, [{ t: 2, v: 1, min: null, avg: null, max: null }])
  assert.equal(parseTrends(null, 9_000_000).series.size, 0)
})

test('a metric finds its series, in the unit of the rule where there is a choice', () => {
  assert.equal(trendFor(day, 'system.db', 'connections')?.key, 'db_connection_pressure')
  assert.equal(trendFor(day, 'system.db', 'connections', 'count')?.key, 'db_connections_total')
  assert.equal(trendFor(day, 'system.db', 'size'), undefined)
  // One sample is no trend.
  assert.equal(trendFor(day, 'system.operations', 'failed_24h'), undefined)
})

test('a sparkline starts at zero, and one that is all zero lies at the bottom', () => {
  assert.deepEqual(sparkDomain(day.series.get('db_connections_total')!), [0, 10])
  assert.deepEqual(sparkDomain({ key: 'x', label: 'x', unit: 'count', source: '', counts: false, points: [{ t: 1, v: 0 }, { t: 2, v: 0 }] }), [0, 1])
})

test('failed operations are counts: added up in steps, and their number is how many', () => {
  const until = Math.floor(new Date(2026, 11, 20, 12, 10).getTime() / 1000)
  const noon = until - 600
  // A point's time ends at created_at, so the one at noon belongs to the half hour before it.
  const points = [[noon - 1500, 0], [noon, 2], [noon + 300, 1], [noon + 600, 4]].map(([created_at, value]) => ({ created_at, value, min: null, avg: null, max: null }))
  const trend = parseTrends({ checked_at: until, window_hours: 24, series: [{ key: 'operations_failed', unit: 'count', points }] }).series.get('operations_failed')!
  assert.equal(trend.counts, true)
  assert.deepEqual(trend.points.map(p => [p.from, p.to, p.v]), [[noon - 1800, noon, 2], [noon, until, 5]])
  assert.equal(readingOf(trend), 7)
  assert.equal(readingOf(day.series.get('db_connections_total')!), 10)
  assert.equal(readingOf({ ...trend, points: [] }), null)
})

test('the range of a point is read with it', () => {
  const ranged = parseTrends({ series: [{ key: 'x', points: [{ created_at: 1, value: 2, min: 1, avg: 2, max: 3 }] }] })
  assert.deepEqual(ranged.series.get('x')?.points, [{ t: 1, v: 2, min: 1, avg: 2, max: 3 }])
})

test('the step that is still running ends now, not in the future', () => {
  const t = parseTrends({ checked_at: 1400, series: [{ key: 'x', points: pts(1, 2, 3) }] }).series.get('x')!
  assert.deepEqual(t.points.map(p => p.t), [1000, 1300, 1400])
  // Recording began where the first step did.
  assert.equal(t.since, 700)
})

test('failed operations are shown when they failed, where the server has that and there is a bar to draw', () => {
  const answer = (failed: number[] | null) =>
    parseTrends({ checked_at: 5000, series: [{ key: 'operations_failed_24h', unit: 'count', points: pts(3, 3) }, ...(failed ? [{ key: 'operations_failed', unit: 'count', points: pts(...failed) }] : [])] })
  assert.equal(trendFor(answer([0, 3]), 'system.operations', 'failed_24h', 'count')?.key, 'operations_failed')
  assert.equal(trendFor(answer([2]), 'system.operations', 'failed_24h', 'count')?.key, 'operations_failed')
  // Recorded since a moment ago, and what failed was before.
  assert.equal(trendFor(answer([0, 0]), 'system.operations', 'failed_24h', 'count')?.key, 'operations_failed_24h')
  assert.equal(trendFor(answer(null), 'system.operations', 'failed_24h', 'count')?.key, 'operations_failed_24h')
})
