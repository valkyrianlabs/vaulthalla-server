import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  accessSetBy,
  accessText,
  bucketError,
  bucketRefusal,
  bucketsMoving,
  estimateTotal,
  fillPercent,
  fillRatio,
  heldFiles,
  knownAddRefusal,
  lastSync,
  readOrderLabel,
  removalProblems,
  validateShortName,
  type BucketEstimate,
  type BucketRemoval,
} from './bucketRules.ts'
import { hasSeveralBuckets, splitBucketNames, vaultBuckets, type Bucket } from './vaultBuckets.ts'
import wsContract from '../util/generated/wsContract.json' with { type: 'json' }

const fill = (over: Partial<NonNullable<Bucket['fill']>> = {}): NonNullable<Bucket['fill']> => ({
  files: 100,
  bytes: 1000,
  pending_files: 0,
  pending_bytes: 0,
  waiting_for_restore: 0,
  waiting_bytes: 0,
  source_unavailable: 0,
  missing: 0,
  ...over,
})

const bucket = (over: Partial<Bucket> = {}): Bucket => ({
  id: 1,
  name: 'aws',
  api_key_id: 3,
  bucket: 'family-aws',
  storage_tier: null,
  state: 'active',
  read_rank: null,
  added_at: 1,
  active_at: 1,
  ...over,
})

test('a vault’s buckets come from remotes, else from its one bucket', () => {
  assert.deepEqual(vaultBuckets({ type: 'local' }), [])
  assert.deepEqual(vaultBuckets({ type: 's3', bucket: 'b', api_key_id: 3 }), [{ name: '', bucket: 'b', api_key_id: 3, state: 'active' }])
  assert.equal(vaultBuckets({ type: 's3', bucket: 'family-aws', remotes: [bucket(), bucket({ id: 2, name: 'b2' })] }).length, 2)
  assert.equal(hasSeveralBuckets({ type: 's3', remotes: [bucket()] }), false)
  assert.equal(hasSeveralBuckets({ type: 's3', remotes: [bucket(), bucket({ id: 2 })] }), true)
  assert.deepEqual(splitBucketNames('family-aws, family-b2'), ['family-aws', 'family-b2'])
  assert.deepEqual(splitBucketNames(null), [])
})

test('progress goes by bytes, falls back to files, and never says done while a file is missing', () => {
  assert.equal(fillRatio(null), null)
  assert.equal(fillRatio(fill({ files: 0, bytes: 0 })), 1)
  assert.equal(fillRatio(fill()), 1)
  assert.equal(fillRatio(fill({ pending_files: 1, pending_bytes: 750 })), 0.25)
  assert.equal(fillRatio(fill({ pending_files: 10, pending_bytes: 100, waiting_for_restore: 10, waiting_bytes: 400 })), 0.5)
  // Files without a known size: bytes would overstate it.
  assert.equal(fillRatio(fill({ missing: 5 })), 0.95)
  // Only an empty file is missing.
  assert.equal(fillRatio(fill({ pending_files: 1, pending_bytes: 0 })), 0.99)
  assert.equal(heldFiles(fill({ pending_files: 3, waiting_for_restore: 2, source_unavailable: 1, missing: 1 })), 93)
  assert.equal(fillPercent(null), null)
  assert.equal(fillPercent(0.999), '99 %')
  assert.equal(fillPercent(1), '100 %')
})

test('the last sync and what it says about the bucket', () => {
  assert.equal(lastSync(bucket()).kind, 'never')
  const pass = { status: 'stalled', started_at: 10, finished_at: 20, error: 'over budget' }
  assert.deepEqual(lastSync(bucket({ last_pass: pass })), { kind: 'failed', at: 20 })
  // A vault with one bucket has no last_error of its own.
  assert.equal(bucketError(bucket({ last_pass: pass, last_error: null })), 'over budget')
  assert.equal(bucketError(bucket({ last_pass: pass, last_error: 'no route' })), 'no route')
  assert.equal(bucketError(bucket({ last_pass: pass, state: 'paused' })), null, 'the pause is the reason')
  assert.equal(bucketError(bucket({ last_pass: { ...pass, status: 'success' } })), null)
  assert.equal(bucketsMoving([bucket(), bucket({ state: 'filling' })]), true)
  assert.equal(bucketsMoving([bucket({ state: 'paused' })]), false)
})

test('access says nothing while it is full', () => {
  const access = (mode: 'full' | 'read_only' | 'none') => ({ mode, reason: null, set_by: null, set_at: null })
  assert.equal(accessText(access('full'), true), null)
  assert.match(accessText(access('none'), true) ?? '', /other buckets/)
  assert.match(accessText(access('none'), false) ?? '', /can’t be opened/)
  assert.equal(accessSetBy('user:ada'), 'ada')
  assert.equal(accessSetBy('system:storage'), 'the server')
  assert.equal(readOrderLabel(null), 'By price')
  assert.equal(readOrderLabel(0), 'First')
  assert.equal(readOrderLabel(7), 'Position 7')
})

test('short names follow the server’s rule', () => {
  assert.equal(validateShortName('', ['b2']), null)
  assert.equal(validateShortName('b2-cold', ['b2']), null)
  assert.match(validateShortName('12', []) ?? '', /only digits/)
  assert.match(validateShortName('B2', []) ?? '', /lowercase/)
  assert.match(validateShortName('b2', ['b2']) ?? '', /that name/)
})

test('a total is never made up', () => {
  const estimate = (upload: string | null, fetched: (string | null)[], unpriced: string | null = null) =>
    ({
      upload: { files: 1, bytes: 1, estimated_cost: upload },
      fetched: fetched.map((estimated_cost, i) => ({ remote_id: i, remote: 'aws', bucket: 'a', files: 1, bytes: 1, estimated_cost })),
      unpriced,
    }) as unknown as BucketEstimate['estimate']
  assert.equal(estimateTotal(estimate('0.50', ['1.25'])), 1.75)
  assert.equal(estimateTotal(estimate('0.50', [null])), null)
  assert.equal(estimateTotal(estimate('0.50', [], 'no price')), null)
})

test('what can’t get a second bucket is known before the server is asked', () => {
  const sync = (strategy: string, conflict_policy: string) => ({ strategy, conflict_policy })
  assert.equal(knownAddRefusal({ storage_layout: 'opaque_v1', remotes: [{}], sync: sync('cache', 'ask') }), null)
  assert.equal(knownAddRefusal({ storage_layout: 'path_v0' }), 'layout_not_opaque')
  assert.equal(knownAddRefusal({ storage_layout: 'opaque_v1', remotes: [{}, {}, {}, {}] }), 'too_many_remotes')
  assert.equal(knownAddRefusal({ storage_layout: 'opaque_v1', sync: sync('mirror', 'keep_remote') }), 'mirror_not_local')
  assert.equal(knownAddRefusal({ storage_layout: 'opaque_v1', sync: sync('mirror', 'keep_local') }), null)
  assert.match(bucketRefusal(knownAddRefusal({ storage_layout: 'transparent' }), 4)?.text ?? '', /encrypted vault/)
})

const none = { files: 0, bytes: 0, paths: [] }
const removal = (plan: Partial<BucketRemoval['plan']>, codes: string[]): BucketRemoval =>
  ({
    vault_id: 4,
    vault_name: 'photos',
    remote_id: 2,
    remote: 'b2',
    bucket: 'family-b2',
    started: false,
    blockers: codes.map(code => ({ code, message: `server: ${code}` })),
    plan: { files: 10, bytes: 100, held: 8, disk_only: none, only_copy: none, unreadable: 0, only_archived: none, trash: none, versions: 0, fetch_cost: null, currency: null, unpriced: null, ...plan },
  }) as BucketRemoval

test('each case behind a removal’s refusal is told apart', () => {
  const choices = { fetchFirst: false, archivedOk: false }
  const only = { files: 3, bytes: 30, paths: ['/a', '/b'] }
  assert.deepEqual(removalProblems(removal({}, []), choices, false), [])

  const [first] = removalProblems(removal({ only_copy: only }, ['only_copy']), choices, false)
  assert.equal(first.key, 'only_copy')
  assert.deepEqual([first.paths, first.more], [['/a', '/b'], 1])

  const unreadable = removal({ only_copy: only, unreadable: 1 }, ['only_copy'])
  const fetching = { ...choices, fetchFirst: true }
  assert.match(removalProblems(unreadable, fetching, true)[0].todo, /Resume it/)
  assert.match(removalProblems(unreadable, fetching, false)[0].todo, /vh fs restore/)

  const both = removalProblems(removal({ trash: only, versions: 1, only_archived: only }, ['only_copy', 'only_copy', 'only_archived_copies']), choices, false)
  assert.deepEqual(both.map(p => p.key), ['trash', 'versions', 'archived'])
  assert.deepEqual(removalProblems(removal({ only_copy: only }, ['fetch_no_space']), fetching, false).map(p => p.key), ['no_space'])
  // One the console has no words for keeps the server's.
  assert.equal(removalProblems(removal({}, ['something_new']), choices, false)[0].title, 'server: something_new')
})

test('every refusal of the bucket commands has words, and none shows its code or says “remote”', () => {
  // The generic kinds, and what vault.recovery-style gates share, keep the server's sentence.
  const generic = new Set(['denied', 'not_found', 'invalid', 'conflict', 'unauthorized', 'recovery_cooldown', 'no_remote'])
  const commands = ['vault.remote.add', 'vault.remote.remove', 'vault.remote.set']
  for (const command of (wsContract as unknown as { ws: { command: string; refusal_kinds: string[] }[] }).ws) {
    if (!commands.includes(command.command)) continue
    for (const code of command.refusal_kinds) {
      if (generic.has(code)) continue
      const refusal = bucketRefusal(code, 4)
      assert.ok(refusal, `${command.command}: ${code}`)
      assert.ok(!refusal.text.includes(code) && !/remote/i.test(refusal.text), code)
    }
  }
  assert.ok(bucketRefusal('several_remotes_unsupported', 4))
  assert.equal(bucketRefusal('denied', 4), null)
  assert.equal(bucketRefusal(undefined, 4), null)
})
