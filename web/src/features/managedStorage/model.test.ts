import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  leaveUrl,
  listedVaults,
  newVaultsOn,
  offerFullyRequested,
  offNeedsConfirm,
  pendingRequest,
  progressRatio,
  stateTone,
  switchable,
  usageRatio,
} from './model.ts'
import { approveHint, COPY, planSentence } from './copy.ts'

test('state tones follow the server state', () => {
  assert.equal(stateTone({ state: 'active', access: 'full', reason: null }), 'ok')
  assert.equal(stateTone({ state: 'active', access: 'read_only', reason: null }), 'warn')
  assert.equal(stateTone({ state: 'moved', access: 'none', reason: null }), 'danger')
  assert.equal(stateTone({ state: 'waiting', access: null, reason: 'payment_required' }), 'warn')
  assert.equal(stateTone({ state: 'off', access: null, reason: null }), 'neutral')
})

test('progress and usage ratios are null while unknown', () => {
  assert.equal(progressRatio({ progress: null }), null)
  assert.equal(progressRatio({ progress: { bytes_total: 0, bytes_done: 0 } as never }), null)
  assert.equal(progressRatio({ progress: { bytes_total: 10, bytes_done: 5 } as never }), 0.5)
  assert.equal(usageRatio({ used_bytes: null, quota_bytes: 10 }), null)
  assert.equal(usageRatio({ used_bytes: 20, quota_bytes: 10 }), 1)
})

test('offered vaults are in the banner only; switches and confirmations', () => {
  const vaults = [{ switch: 'offered' }, { switch: 'on' }, { switch: null }] as never
  assert.equal(listedVaults({ vaults }).length, 2)
  assert.equal(switchable({ storage: 'own', state: 'own' }), false)
  assert.equal(switchable({ storage: 'managed', state: 'active' }), true)
  assert.equal(offNeedsConfirm({ state: 'active' }), true)
  assert.equal(offNeedsConfirm({ state: 'waiting' }), false)
  assert.equal(leaveUrl({ ejection: { portal_url: 'https://example.test/eject' } }), 'https://example.test/eject')
  assert.equal(leaveUrl({ ejection: { portal_url: 'javascript:alert(1)' } }), null)
  assert.equal(leaveUrl({ ejection: null }), null)
})

test('the copy is neutral: it never names the service or ties it to recovery', () => {
  const all =
    JSON.stringify(COPY) +
    ['active', 'past_due', 'restricted', 'suspended', 'ended', null].map(s => planSentence(s, 'p')).join(' ') +
    approveHint({ approve: 'vh cloud storage approve 4', requested_by: 'user:alice', expires_at: 1 }, 'later')
  // Spelled in parts so the claims lint, which reads this file too, sees no claim here.
  assert.doesNotMatch(all, new RegExp(['vaulthalla', 'cloud'].join('[ .]'), 'i'))
  assert.doesNotMatch(all, /recover/i)
})

const request = (state: string) =>
  ({
    id: 4,
    kind: 'vault',
    vault_id: 5,
    vault_name: 'music',
    requested_by: 'user:alice',
    requested_at: 1,
    expires_at: 2,
    account_key_generation: 1,
    account_key_fingerprint: '741a-97c7-d21a-4099-45fd-efcb-4ad4-825c',
    state,
    resolved_by: null,
    resolved_at: null,
    reason: null,
    approve: 'vh cloud storage approve 4',
  }) as never

test('a console request waits for approval: only a pending one shows, with how to approve it', () => {
  assert.equal(pendingRequest(null), null)
  assert.equal(pendingRequest(undefined), null)
  assert.equal(pendingRequest(request('approved')), null)
  assert.equal(pendingRequest(request('void')), null)
  assert.equal(pendingRequest(request('expired')), null)
  assert.equal(pendingRequest(request('pending'))?.id, 4)
  const hint = approveHint({ approve: 'vh cloud storage approve 4', requested_by: 'user:alice', expires_at: 2 }, 'Monday')
  assert.match(hint, /vh cloud storage approve 4/)
  assert.match(hint, /paired device/)
  assert.match(hint, /alice/)
  assert.doesNotMatch(hint, /user:/)
  assert.match(hint, /Monday/)
})

test('the standing policy reads on only while the server applies it', () => {
  assert.equal(newVaultsOn({ new_vaults_state: 'on' }), true)
  assert.equal(newVaultsOn({ new_vaults_state: 'off' }), false)
  assert.equal(newVaultsOn({ new_vaults_state: 'suspended' }), false)
})

test('the offer has nothing to ask once every offered vault is requested', () => {
  assert.equal(offerFullyRequested({ offered: [] }), false)
  assert.equal(offerFullyRequested({ offered: [{ request: request('pending') }, { request: null }] as never }), false)
  assert.equal(offerFullyRequested({ offered: [{ request: request('pending') }] as never }), true)
})
