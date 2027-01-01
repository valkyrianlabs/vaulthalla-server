import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  aloneText,
  byName,
  evidence,
  filePercent,
  finishedRounds,
  heldBar,
  heldPercent,
  lastFailure,
  nextText,
  overviewText,
  retryText,
  roughly,
  roundBar,
  roundPercent,
  roundState,
  showsRound,
  signText,
  syncSign,
  timeLeft,
  undone,
  vaultRounds,
  withEvent,
  type RemoteParity,
  type RemoteProgress,
  type SyncFile,
  type SyncPass,
  type VaultProgress,
} from './model.ts'

const NOW = 1_800_000_000
const GB = 1e9
const MB = 1e6
const at = NOW * 1000

const file = (over: Partial<SyncFile> = {}): SyncFile => ({
  file_id: 1,
  path: '/reels/harbour.mov',
  bytes: 47 * GB,
  direction: 'up',
  state: 'active',
  bytes_done: 0,
  bytes_fetched: null,
  bytes_per_second: null,
  started_at: NOW - 60,
  ended_at: null,
  parts_retried: 0,
  error: null,
  retry: null,
  ...over,
})

const pass = (over: Partial<SyncPass> = {}): SyncPass => ({
  run: 'r',
  trigger: 'schedule',
  scoped: false,
  phase: 'transferring',
  status: 'running',
  reason: null,
  started_at: NOW - 3600,
  ended_at: null,
  total: { files: 4, bytes: 100 * GB },
  done: { files: 2, bytes: 40 * GB },
  failed: { files: 0, bytes: 0 },
  waiting: { files: 0, bytes: 0 },
  bytes_moved: 50 * GB,
  removals: 0,
  removals_done: 0,
  bytes_per_second: 9 * MB,
  time_left: null,
  active: [file()],
  active_hidden: 0,
  failures: [],
  next: [],
  ...over,
})

const tally = (files: number, bytes: number) => ({ files, bytes })
const copy = (over: Partial<RemoteParity> = {}): RemoteParity => ({
  remote_id: 1,
  name: 'aws',
  provider: 'AWS',
  storage_tier: 'deep_archive',
  bucket: 'films',
  state: 'active',
  access: 'full',
  all: tally(10, 100 * GB),
  held: tally(10, 100 * GB),
  proof: { listed: tally(0, 0), checksum: tally(10, 100 * GB), records: tally(0, 0) },
  missing: [],
  listed_at: null,
  last_success_at: null,
  surveyed_at: NOW,
  ...over,
})

test('a round counts bytes inside files in flight, and is never 100% while it runs', () => {
  assert.equal(roundPercent(pass()), 50)
  assert.deepEqual(roundBar(pass()), { done: 40, moving: 10 })
  assert.equal(roundPercent(pass({ bytes_moved: 100 * GB })), 99.9)
  assert.equal(roundPercent(pass({ bytes_moved: 100 * GB, status: 'success' })), 100)
})

test('a round of empty files counts files, one of deletions counts those', () => {
  assert.equal(roundPercent(pass({ total: tally(4, 0), done: tally(1, 0), bytes_moved: 0 })), 25)
  assert.equal(roundPercent(pass({ total: tally(0, 0), removals: 8, removals_done: 2, bytes_moved: 0 })), 25)
})

test('a round that found nothing to do has no card', () => {
  assert.equal(showsRound(null), false)
  assert.equal(showsRound(pass({ total: tally(0, 0), removals: 0 })), false)
  assert.equal(showsRound(pass({ total: tally(0, 0), removals: 1 })), true)
})

test('a file fetched from another copy first is half way when it has arrived here', () => {
  assert.equal(filePercent(file({ bytes: 100, bytes_done: 25 })), 25)
  assert.equal(filePercent(file({ bytes: 100, bytes_fetched: 100, bytes_done: 0 })), 50)
  assert.equal(filePercent(file({ bytes: 100, bytes_fetched: 100, bytes_done: 100 })), 100)
})

test('a time left is a range, no more precise than it can be', () => {
  assert.equal(timeLeft(null), null)
  const left = (low_seconds: number, high_seconds: number) => timeLeft({ low_seconds, high_seconds, alone: null })
  assert.equal(left(40 * 60, 50 * 60), '40 to 50 min left')
  assert.equal(left(6600, 3 * 3600), '1 h 50 min to 3 h left')
  assert.equal(left(50 * 60, 70 * 60), '50 min to 1 h 10 min left')
  assert.equal(left(10, 20), 'less than a minute left')
  assert.equal(left(20, 240), 'up to 4 min left')
  assert.equal(left(300, 300), 'about 5 min left')
})

test('lengths of time around the edges', () => {
  assert.equal(roughly(59), 'less than a minute')
  assert.equal(roughly(60), '1 min')
  assert.equal(roughly(59 * 60 + 40), '1 h')
  assert.equal(roughly(3600 * 47), '47 h')
  assert.equal(roughly(3600 * 72), '3 days')
})

test('a slow end is explained, before and during it', () => {
  const alone = { files: 1, bytes: 47 * GB, seconds: 5000, bytes_per_second: 9 * MB }
  const slow = { low_seconds: 5000, high_seconds: 9000, alone }
  assert.equal(aloneText(pass()), null)
  assert.match(aloneText(pass({ time_left: slow, waiting: tally(3, GB) })) ?? '', /goes alone, at about 9 MB\/s, so the end is slower/)
  assert.match(aloneText(pass({ time_left: slow })) ?? '', /One file is left/)
})

test('a dropped connection says which part and when it goes again, by the server’s clock', () => {
  const retry = { part: 374, parts: 752, attempt: 2, attempts: 6, next_try_at: NOW + 30, cause: 'connection' as const }
  const text = retryText(file({ state: 'retrying', retry }), 24, at)
  assert.equal(text, 'The connection dropped at part 374 of 752. That part goes again in 6 s (retry 2 of 6); the parts before it are kept.')
  assert.match(retryText(file({ retry }), 0, at + 60_000) ?? '', /goes again now/)
  assert.equal(retryText(file(), 0, at), null)
  assert.equal(roundState(pass({ active: [file({ state: 'retrying', retry })] }), NOW).label, 'Retrying a part')
})

test('when the next round is due', () => {
  const next = (state: 'none' | 'scheduled' | 'after_running' | 'starting', due_at: number | null = null, after_seconds: number | null = null) =>
    nextText({ state, due_at, after_seconds }, 'active', 0, at)
  assert.equal(next('scheduled', NOW + 45), 'Next round in 45 s')
  assert.equal(next('scheduled', NOW + 300), 'Next round in 5 min')
  assert.equal(next('scheduled', NOW - 3), 'Next round starts now')
  assert.equal(next('after_running', null, 300), 'Next round 5 min after this one')
  assert.equal(next('none'), 'Sync is off')
  assert.equal(nextText({ state: 'none', due_at: null, after_seconds: null }, 'paused', 0, at), 'Paused')
})

test('a copy is 100% only when nothing is missing', () => {
  assert.equal(heldPercent(copy()), 100)
  assert.equal(heldPercent(copy({ all: tally(100_000, 100 * GB), held: tally(99_999, 100 * GB) })), 99.9)
  assert.equal(heldPercent(copy({ all: tally(0, 0), held: tally(0, 0) })), 100)
})

test('what only this server says is shown apart from what the provider confirms', () => {
  const mixed = copy({ proof: { listed: tally(5, 50 * GB), checksum: tally(3, 25 * GB), records: tally(2, 25 * GB) }, listed_at: NOW - 86_400 * 9 })
  assert.deepEqual(heldBar(mixed), { confirmed: 75, records: 25 })
  const lines = evidence(mixed, at)
  assert.equal(lines.length, 3)
  assert.match(lines[0], /^In the provider’s own list of .+: 5 files\.$/)
  assert.equal(lines[1], 'Upload confirmed by the provider’s checksum: 3 files.')
  assert.equal(lines[2], 'Known only from this server’s records: 2 files.')
  assert.deepEqual(evidence(copy(), at), ['Upload confirmed by the provider’s checksum: all 10.'])
})

const remote = (over: Partial<RemoteProgress> = {}): RemoteProgress => ({
  remote_id: 1,
  name: 'aws',
  provider: 'AWS',
  storage_tier: null,
  bucket: 'films',
  state: 'active',
  access: 'full',
  running: null,
  last: null,
  next: { state: 'scheduled', due_at: NOW + 300, after_seconds: null },
  ...over,
})
const vault = (vault_id: number, vault_name: string, ...remotes: RemoteProgress[]): VaultProgress => ({
  vault_id,
  vault_name,
  whole_vault: true,
  names_hidden: false,
  remotes,
})

test('an event replaces its vault, adds a new one, and takes away one that ended for this account', () => {
  const [films, music] = [vault(3, 'films'), vault(4, 'music')]
  const both = { now: NOW, vaults: [films, music] }
  const newer = vault(3, 'films', remote())
  assert.deepEqual(withEvent(both, { now: NOW + 1, vault: newer }), { now: NOW + 1, vaults: [newer, music] })
  assert.deepEqual(withEvent(undefined, { now: NOW, vault: films }), { now: NOW, vaults: [films] })
  assert.deepEqual(withEvent(both, { vault_id: 3, subscribed: false }), { now: NOW, vaults: [music] })
  assert.equal(withEvent(both, { now: NOW }), null)
})

test('what somebody else did in the bucket is said, and never made up', () => {
  const told = (bucket_changes: RemoteParity['bucket_changes']) => undone({ bucket_changes } as unknown as RemoteParity)
  const none = { days: 30, put_back: 0, followed: 0, last_at: null, held: 0 }
  assert.equal(told(null), null)
  assert.equal(told(undefined), null)
  assert.equal(told(none), null)
  assert.equal(
    told({ ...none, put_back: 1, followed: 2 }),
    'Changed in the bucket directly in the last 30 days: 2 changes taken over, 1 file put back.',
  )
})

test('the sign: files on their way, trouble, or nothing', () => {
  const sign = (...remotes: RemoteProgress[]) => syncSign({ now: NOW, vaults: [vault(3, 'films', ...remotes)] })
  const moving = pass({ total: tally(4, 4 * GB), bytes_moved: GB, bytes_per_second: MB })
  assert.equal(sign(remote()), null)
  assert.equal(sign(remote({ running: pass({ total: tally(0, 0) }) })), null, 'a round that only compares')
  assert.deepEqual(sign(remote({ running: moving })), { kind: 'moving', percent: 25 })
  assert.equal(signText({ kind: 'moving', percent: 25 }), 'syncing, 25%')
  // Two rounds are one figure, by bytes.
  assert.equal(sign(remote({ running: moving }), remote({ remote_id: 2, running: pass({ total: tally(1, 6 * GB), bytes_moved: 3 * GB, bytes_per_second: MB }) }))?.percent, 40)
  assert.equal(sign(remote({ running: { ...moving, failed: tally(1, GB) } }))?.kind, 'trouble')

  // A round left a file behind: until the next one takes it up.
  const ended = pass({ status: 'error', failed: tally(1, GB), ended_at: NOW })
  assert.deepEqual(sign(remote({ last: ended })), { kind: 'trouble', percent: null })
  assert.equal(signText({ kind: 'trouble', percent: null }), 'a sync needs a look')
  assert.equal(sign(remote({ last: ended, running: moving }))?.kind, 'moving')

  // Nothing arrived in the last half minute: trouble once the files had a minute to begin.
  const silent = (started: number) => pass({ total: tally(1, GB), bytes_per_second: null, active: [file({ started_at: started })] })
  assert.equal(sign(remote({ running: silent(NOW - 40) }))?.kind, 'moving')
  assert.equal(sign(remote({ running: silent(NOW - 90) }))?.kind, 'trouble')
  assert.equal(roundState(silent(NOW - 90), NOW).label, 'Nothing is moving')
})

test('rounds of several vaults: running first, then what a last round left behind', () => {
  const running = pass({ total: tally(1, GB) })
  const ended = pass({ status: 'error', failed: tally(2, GB) })
  const vaults = byName([vault(4, 'music', remote({ running })), vault(3, 'films', remote({ last: ended }), remote({ remote_id: 2 }))])
  assert.deepEqual(vaults.map(v => v.vault_name), ['films', 'music'])
  assert.deepEqual(vaultRounds(vaults).map(r => r.vault.vault_name), ['music', 'films'])
  assert.equal(overviewText(vaults), 'One vault is syncing.')
  assert.equal(overviewText([vaults[0]]), 'Some files could not be sent. They go again in the next round.')
  assert.equal(overviewText([vault(3, 'films', remote())]), 'Nothing is being sent right now.')
})

test('a round that ran and got everything through is told once, and no other end is called that', () => {
  const running = pass({ run: 'a', removals: 0 })
  const ran = vaultRounds([vault(3, 'films', remote({ running }))])
  const after = (last: Partial<SyncPass> | null, now: SyncPass | null = null) => finishedRounds(ran, [vault(3, 'films', remote({ running: now, last: last && pass({ run: 'a', status: 'success', ended_at: NOW, ...last }) }))])
  assert.deepEqual(after({}).map(r => r.pass.status), ['success'])
  assert.equal(after(null).length, 0)
  assert.equal(after({ run: 'b' }).length, 0)
  assert.deepEqual(after({ status: 'cancelled' }).map(r => r.pass.status), ['cancelled'])
  assert.equal(after({ failed: { files: 1, bytes: 1 } }).length, 0)
  assert.equal(after({}, pass({ run: 'c' })).length, 0)
  assert.equal(finishedRounds(ran, []).length, 0)
})

test('a round that failed as a whole is told, one that left files behind tells them itself', () => {
  const remote = (last: Partial<SyncPass> | null, running: SyncPass | null = null) => ({ running, last: last && pass(last) }) as RemoteProgress
  const none = { files: 0, bytes: 0 }
  const refused = { status: 'error' as const, reason: '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>', failed: none }
  assert.equal(lastFailure(remote(refused)), 'The last round failed: S3 GET failed (HTTP 403): Access Denied')
  assert.equal(lastFailure(remote({ ...refused, reason: null })), 'The last round failed.')
  assert.equal(lastFailure(remote({ ...refused, failed: { files: 1, bytes: 1 } })), null)
  assert.equal(lastFailure(remote({ status: 'success' })), null)
  assert.equal(lastFailure(remote(null)), null)
  assert.equal(overviewText([{ vault_id: 1, vault_name: 'a', remotes: [remote(refused)] } as unknown as VaultProgress]), 'The last round of one vault failed.')

  // One that stopped is no "Nothing is being sent": what waits may wait for good.
  const stopped = { status: 'stalled' as const, reason: "bucket_stopped: reels isn't the bucket this vault knew", failed: none }
  assert.equal(lastFailure(remote(stopped)), "The last round stopped early: reels isn't the bucket this vault knew")
  assert.match(lastFailure(remote({ ...stopped, reason: 'S3 request budget exceeded for PUT' }))!, /^The last round stopped early: It reached this vault’s limit of PUT requests/)
  const of = (id: number, ...remotes: RemoteProgress[]) => ({ vault_id: id, vault_name: 'a', remotes }) as unknown as VaultProgress
  assert.equal(overviewText([of(1, remote(stopped)), of(2, remote({ status: 'success' }))]), 'The last round of one vault stopped early.')
  assert.equal(overviewText([of(1, remote(stopped)), of(2, remote(refused))]), 'The last round of 2 vaults failed or stopped early.')
})
