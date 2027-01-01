import assert from 'node:assert/strict'
import test from 'node:test'
import { parseTrends, sparkDomain, trendFor } from './series.ts'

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
  assert.deepEqual(day.series.get('operations_failed_24h')?.points, [{ t: 2, v: 1 }])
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
  assert.deepEqual(sparkDomain({ key: 'x', label: 'x', unit: 'count', source: '', points: [{ t: 1, v: 0 }, { t: 2, v: 0 }] }), [0, 1])
})
