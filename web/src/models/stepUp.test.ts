import { test } from 'node:test'
import assert from 'node:assert/strict'
import { identityOpensVault, identityPausedText, isTargetBound, readStepUp, stepUpAction, stepUpWindowText } from './stepUp.ts'

test('reads a step_up_required refusal', () => {
  const r = readStepUp('step_up_required', {
    code: 'step_up_required',
    family: 'identity.admin',
    target: null,
    methods: ['webauthn', 'password_totp', 'sms'],
    max_age_seconds: 300,
  })
  assert.deepEqual(r, { family: 'identity.admin', target: null, methods: ['webauthn', 'password_totp'], max_age_seconds: 300, vault_id: null, paused_for: null })
})

test('ignores other refusals and unknown families', () => {
  assert.equal(readStepUp('denied', { family: 'keys' }), null)
  assert.equal(readStepUp('step_up_required', { family: 'everything' }), null)
  assert.equal(readStepUp('step_up_required', null), null)
})

test('target-bound families confirm one change', () => {
  const keys = readStepUp('step_up_required', { family: 'keys', target: 'vault.keys.export:7', methods: [] })
  assert.ok(keys)
  assert.equal(keys.target, 'vault.keys.export:7')
  assert.equal(isTargetBound('keys'), true)
  assert.equal(isTargetBound('settings'), false)
  assert.equal(stepUpWindowText(keys), 'This confirms this one change.')
  assert.match(stepUpWindowText({ family: 'settings', target: null, methods: [], max_age_seconds: 300, vault_id: null, paused_for: null }), /next 5 minutes/)
})

test('linking a server names what it trusts, though it asks for the device.trust family', () => {
  assert.equal(stepUpAction({ family: 'device.trust', target: 'peer.link.start:tofu:10.0.0.5:36972' }), 'Link this server with another server')
  assert.equal(stepUpAction({ family: 'device.trust', target: 'peer.pairing.approve:r1:ab:cd' }), 'Link this server with another server')
  assert.equal(stepUpAction({ family: 'device.trust', target: 'cloud.relay.enable' }), 'Trust a device')
  assert.equal(stepUpAction({ family: 'device.trust', target: null }), 'Trust a device')
  assert.equal(stepUpAction({ family: 'keys', target: 'peer.x' }), 'Handle vault encryption keys')
  assert.equal(stepUpAction({ family: 'keys', target: 'vault.remote.add:5' }), 'Add a bucket to this vault')
  assert.equal(stepUpAction({ family: 'keys', target: 'vault.remote.remove:5' }), 'Remove a bucket from this vault')
  assert.equal(stepUpAction({ family: 'keys', target: 'vault.remote.abort:5' }), 'Stop a change of this vault’s buckets')
  assert.equal(stepUpAction({ family: 'keys', target: 'mirror.add:5' }), 'Give a linked server this vault’s keys')
  assert.equal(stepUpAction({ family: 'keys', target: 'mirror.opaque.offer:5' }), 'Offer this vault to a linked server as an opaque copy')
  assert.equal(stepUpAction({ family: 'data.destroy', target: 'mirror.cancel:5' }), 'End a vault’s mirror')
  assert.equal(stepUpAction({ family: 'data.destroy', target: 'mirror.opaque.end:7' }), 'Remove an opaque copy on a linked server')
  assert.equal(stepUpAction({ family: 'data.destroy', target: 'mirror.opaque.remove:7' }), 'Remove an opaque copy held here')
  assert.equal(stepUpAction({ family: 'data.destroy', target: 'mirror.takeover:5' }), 'Take over as a vault’s core')
  assert.equal(stepUpAction({ family: 'keys', target: 'mirror.relink:5' }), 'Relink a vault with a linked server')
  assert.equal(stepUpAction({ family: 'data.destroy', target: 'storage.vault.remove:5' }), 'Permanently remove data')
})

test('an identity check names the vault it opens, and a pause its wait', () => {
  const r = readStepUp('step_up_required', { family: 'identity', target: null, methods: ['password'], max_age_seconds: 600, vault_id: 7 })
  assert.ok(r)
  assert.equal(r.vault_id, 7)
  assert.equal(r.paused_for, null)
  assert.equal(stepUpAction(r, 'fs.dir.list'), 'Open a protected vault')
  assert.equal(stepUpAction(r, 'vault.identity.set'), 'Change a protected vault’s identity check')
  assert.match(stepUpWindowText(r), /after 10 minutes idle/)
  assert.equal(identityOpensVault('fs.dir.list'), true)
  assert.equal(identityOpensVault('settings.update'), false)
  const paused = readStepUp('identity_check_paused', { code: 'identity_check_paused', retry_after_seconds: 61 })
  assert.ok(paused)
  assert.equal(paused.family, 'identity')
  assert.equal(paused.paused_for, 61)
  assert.match(identityPausedText(61), /2 minutes/)
  assert.equal(readStepUp('step_up_required', { family: 'keys', vault_id: 7 })?.vault_id, null)
})
