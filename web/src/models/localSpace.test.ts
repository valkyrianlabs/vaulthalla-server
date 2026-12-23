import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  cannotText,
  copyState,
  limitState,
  mergeSources,
  mergeStays,
  neverFrees,
  reasonText,
  totalCost,
  type LocalStatus,
  type RemoteCopy,
} from './localSpace.ts'

const REASONS = [
  'not_cache', 'readable_names', 'mirrored', 'local_versioning', 'buckets_changing', 'key_rotation', 'kept', 'unfinished_upload',
  'open', 'conflict', 'version_backlog', 'not_uploaded', 'bucket_filling', 'bucket_paused', 'bucket_restricted', 'not_published',
  'archived', 'changed_in_bucket', 'unproven', 'unreachable', 'budget', 'snapshot', 'damaged', 'changed', 'busy',
]

const status = (over: Partial<LocalStatus> = {}): LocalStatus => ({
  cannot: null,
  files: { files: 4, bytes: 400 },
  on_disk: { files: 3, bytes: 300 },
  kept: { files: 0, bytes: 0 },
  limit_bytes: null,
  checked: null,
  ...over,
})

test('every reason has a plain sentence, about the server and not about a Mac', () => {
  for (const reason of REASONS) {
    for (const text of [reasonText({ reason, remote: 'b2' }), cannotText(reason)]) {
      assert.doesNotMatch(text, /remote|hydrat|manifest|HEAD|offline|vh fs|_|undefined/, text)
      assert.match(text, /^[A-Z]/, text)
    }
  }
  assert.equal(reasonText({ reason: 'not_uploaded', remote: 'b2' }), 'Bucket “b2” doesn’t have the current content yet')
  assert.equal(reasonText({ reason: 'new_one', text: 'something else' }), 'Something else')
})

test('only what lasts until the vault is changed takes the place of the figures', () => {
  assert.equal(neverFrees(status({ cannot: { reason: 'mirrored', text: '' } })), true)
  assert.equal(neverFrees(status({ cannot: { reason: 'key_rotation', text: '' } })), false)
  assert.equal(neverFrees(status()), false)
})

test('several items make one report', () => {
  const stay = (reason: string, remote: string | null, bytes: number) => ({ reason, text: '', remote, files: 1, bytes, paths: [`/${bytes}`] })
  const merged = mergeStays([{ stays: [stay('kept', null, 1), stay('not_uploaded', 'b2', 5)] }, { stays: [stay('kept', null, 2), stay('not_uploaded', 'aws', 9)] }])
  assert.deepEqual(merged.map(s => [s.reason, s.remote, s.files, s.bytes]), [['not_uploaded', 'aws', 1, 9], ['not_uploaded', 'b2', 1, 5], ['kept', null, 2, 3]])
  assert.deepEqual(merged[2].paths, ['/1', '/2'])
})

test('a cost is only named when all of it is known', () => {
  const source = (name: string, cost: string | null) => ({ name, files: 1, bytes: 10, cost })
  const known = mergeSources([{ sources: [source('b2', '0.25')] }, { sources: [source('b2', '0.50'), source('aws', '1')] }])
  assert.equal(totalCost(known), 1.75)
  const unknown = mergeSources([{ sources: [source('b2', null)] }, { sources: [source('b2', '0.50')] }])
  assert.equal(unknown[0].cost, null)
  assert.equal(unknown[0].bytes, 20)
  assert.equal(totalCost(unknown), null)
  assert.equal(totalCost([]), 0)
})

test('the limit: waiting for uploads is not a failure', () => {
  const checked = (bytes: number, stays: { reason: string; files: number; bytes: number }[] = []) =>
    ({ at: '2026-12-23T00:00:00Z', on_disk_bytes: bytes, stays }) as LocalStatus['checked']
  assert.equal(limitState(status()), 'none')
  assert.equal(limitState(status({ limit_bytes: 100 })), 'unchecked')
  assert.equal(limitState(status({ limit_bytes: 100, checked: checked(100) })), 'met')
  assert.equal(limitState(status({ limit_bytes: 100, checked: checked(101) })), 'waiting')
  assert.equal(limitState(status({ limit_bytes: 100, checked: checked(101, [{ reason: 'kept', files: 1, bytes: 101 }])})), 'unmet')
})

test('an archived copy is up to date and says so', () => {
  const copy = (over: Partial<RemoteCopy>): RemoteCopy => ({ id: 1, name: 'b2', state: 'current', verified: true, archive: 'readable', ...over })
  assert.equal(copyState(copy({})).text, 'Up to date')
  assert.equal(copyState(copy({ archive: 'archived' })).text, 'Up to date, archived')
  assert.equal(copyState(copy({ state: 'behind' })).tone, 'warn')
  assert.equal(copyState(copy({ state: 'missing', archive: null })).tone, 'danger')
})
