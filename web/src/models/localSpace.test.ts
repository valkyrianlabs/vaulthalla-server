import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canStore, commonStore, placeOf } from './storedWhere.ts'
import {
  cannotText,
  copyState,
  inCloudAlready,
  limitState,
  mergeSources,
  mergeStays,
  neverFrees,
  reasonText,
  sumCosts,
  totalCost,
  type LocalStatus,
  type RemoteCopy,
} from './localSpace.ts'

const REASONS = [
  'not_cache', 'stored_on_disk', 'readable_names', 'mirrored', 'local_versioning', 'buckets_changing', 'key_rotation', 'kept', 'unfinished_upload',
  'open', 'conflict', 'version_backlog', 'not_uploaded', 'bucket_filling', 'bucket_paused', 'bucket_restricted', 'not_published',
  'archived', 'changed_in_bucket', 'unproven', 'unreachable', 'budget', 'snapshot', 'damaged', 'changed', 'busy',
  'archived_not_agreed', 'opened_lately', 'previews',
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

test('the mark: at the top of a hybrid vault, never below it, and nothing for what is simply here', () => {
  const file = { kind: 'file', path: '/a.txt', onServer: true } as const
  assert.equal(placeOf(file), null)
  assert.equal(placeOf({ ...file, kept: true })?.mark, 'kept')
  assert.equal(placeOf({ ...file, onServer: false, kept: false })?.mark, 'cloud')
  assert.equal(placeOf({ ...file, store: 'disk' }), null)
  assert.equal(placeOf({ ...file, store: 'cloud', leaving: true })?.mark, 'cloud')
  assert.equal(placeOf({ ...file, store: 'cloud', onServer: false, leaving: false })?.mark, 'cloud')
  const folder = { kind: 'dir', path: '/films', store: 'cloud' } as const
  assert.equal(placeOf({ ...folder, leaving: true })?.mark, 'cloud')
  assert.equal(placeOf({ ...folder, leaving: false })?.mark, 'cloud')
  assert.notEqual(placeOf({ ...folder, leaving: true })?.text, placeOf({ ...folder, leaving: false })?.text)
  // Inside it the line above the list says so for all of it.
  assert.equal(placeOf({ kind: 'file', path: '/films/a.mkv', store: 'cloud', onServer: false, leaving: false }), null)
  // Moved out of it: the file is in the cloud until somebody opens it, whatever its folder says.
  assert.equal(placeOf({ kind: 'file', path: '/papers/a.mkv', store: 'disk', onServer: false })?.mark, 'cloud')
})

test('the two choices are for what is at the top of a hybrid vault', () => {
  const folder = { kind: 'dir', path: '/films', store: 'cloud' } as const
  assert.equal(canStore([folder, { kind: 'file', path: '/a.txt', store: 'disk' }]), true)
  assert.equal(canStore([folder, { kind: 'file', path: '/films/a.mkv', store: 'cloud' }]), false)
  assert.equal(canStore([{ kind: 'dir', path: '/films', kept: false }]), false)
  assert.equal(canStore([]), false)
  assert.equal(commonStore([folder, { ...folder, path: '/tapes' }]), 'cloud')
  assert.equal(commonStore([folder, { ...folder, store: 'disk' }]), null)
  assert.equal(commonStore([]), null)
})

test('it is done already only with, where archived copies are all there is, the agreement', () => {
  const report = (store: 'disk' | 'cloud', archived: boolean, agreed = false) =>
    ({ archived, view: { store, archived_ok: agreed ? { at: '2026-12-23T00:00:00Z', by: 'ann' } : null } }) as const
  assert.equal(inCloudAlready(report('cloud', false)), true)
  assert.equal(inCloudAlready(report('cloud', true)), false)
  assert.equal(inCloudAlready(report('cloud', true, true)), true)
  assert.equal(inCloudAlready(report('disk', false)), false)
})

test('a price is known only when every part has one', () => {
  assert.equal(sumCosts(['1.50', '0.25']), 1.75)
  assert.equal(sumCosts(['1.50', null]), null)
  assert.equal(sumCosts([]), 0)
})
