import assert from 'node:assert/strict'
import { test } from 'node:test'
import { formatBytes } from '../../lib/format.ts'
import { anyRunning, noticeText, percentOf, progressText, reasonText, refusedText, whoOf, type Transfer } from './model.ts'

const GB = 1024 ** 3
const now = Date.UTC(2026, 0, 2, 12)
const at = (hoursAgo: number) => now / 1000 - hoursAgo * 3600

const film = (more: Partial<Transfer> = {}): Transfer => ({
  id: 1, share_id: 's', name: 'Films.zip', email: null, user_agent: null, size_bytes: 100 * GB, sent_bytes: 42.6 * GB, speed: null, state: 'interrupted',
  reason: 'left', resumes: 0, started_at: at(5), moved_at: at(3), ended_at: at(3), ...more,
})

test('only all of it is 100 percent', () => {
  assert.equal(percentOf(film()), 42)
  assert.equal(percentOf(film({ sent_bytes: 100 * GB - 1 })), 99)
  assert.equal(percentOf(film({ state: 'complete', sent_bytes: 100 * GB })), 100)
  assert.equal(percentOf(film({ size_bytes: 0, sent_bytes: 0 })), 100)
})

test('one line says how far, how fast, or since when', () => {
  const running = film({ state: 'running', reason: null, speed: 20 * 1024 ** 2, ended_at: null })
  const all = formatBytes(100 * GB)
  assert.equal(progressText(running, now), `42% of ${all} · ${formatBytes(20 * 1024 ** 2)}/s · about 49 min left`)
  assert.match(progressText({ ...running, speed: 0 }, now), /waiting$/)
  assert.equal(progressText(film(), now), `stopped at 42% of ${all}, 3 hours ago`)
  assert.ok(progressText(film({ state: 'complete', ended_at: at(1) }), now).startsWith(`all of it (${all}), `))
})

test('who it is, as far as anybody knows', () => {
  assert.equal(whoOf(film({ email: 'alex@example.com' })), 'alex@example.com')
  assert.equal(whoOf(film({ user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/18 Safari/605' })), 'Somebody with Safari on macOS')
  assert.equal(whoOf(film()), 'Somebody with an unknown program')
  assert.match(reasonText(film()), /connection/)
  assert.equal(reasonText(film({ reason: null })), '')
})

test('what its sender is told', () => {
  const notice = { id: 1, at: at(0), share_id: 's', share_name: 'Films', package: true, vault_id: 1 }
  assert.deepEqual(noticeText({ ...notice, kind: 'complete', transfer: film({ state: 'complete', email: 'alex@example.com' }) }), {
    title: '“Films” was downloaded', text: 'alex@example.com has all of it.',
  })
  assert.match(noticeText({ ...notice, share_name: '', kind: 'interrupted', transfer: film() }).title, /“Films\.zip” stopped/)
  assert.equal(anyRunning([undefined, { running: 0, interrupted: 1, complete: 0, latest: null, refused: null }]), false)
  assert.equal(anyRunning([{ running: 1, interrupted: 0, complete: 0, latest: null, refused: null }]), true)
})

test('what became of a download that a linked server had no room for', () => {
  const refused = { at: at(0), upload: false, needs: 677e9, left: 412e9, volume: 3e12, period: '1d' as const, room: null, reference: '7F3K-92QD' }
  assert.deepEqual(refusedText(refused, 'vps'), {
    title: 'A download was refused at vps',
    text: 'It needed 677 GB, and the share quota there had 412 GB of 3 TB per day left. With that quota it can never start. Reference: 7F3K-92QD.',
  })
  assert.match(refusedText({ ...refused, upload: true, room: at(-3) }, 'vps').text, /There is room from about/)
})
