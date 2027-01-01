import assert from 'node:assert/strict'
import test from 'node:test'
import { exploredIn, explorerHref } from './address.ts'

const at = 'https://node.test/health/runtime?finding=a.b#trash'

test('what is explored is in the address and comes back from it', () => {
  const explored = { trend: 'db_size_bytes', range: '7d', with: 'fuse_latency_avg_ms' } as const
  const href = explorerHref(at, explored)
  assert.deepEqual(exploredIn(new URL(href).searchParams), explored)
  assert.equal(new URL(href).searchParams.get('finding'), 'a.b')
  assert.equal(explorerHref(href, null), at)
})

test('the default range is not written, and nonsense is not followed', () => {
  assert.equal(new URL(explorerHref(at, { trend: 'x', range: '24h', with: 'x' })).search, '?finding=a.b&trend=x')
  assert.deepEqual(exploredIn(new URLSearchParams('trend=x&range=99y&with=x')), { trend: 'x', range: '24h', with: null })
  assert.equal(exploredIn(new URLSearchParams('range=7d')), null)
})
