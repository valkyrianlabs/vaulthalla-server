import { test } from 'node:test'
import assert from 'node:assert/strict'
import { searchIndex, searchSettings } from './search.ts'
import { rootOf, SECTIONS } from './schema.ts'

const index = searchIndex(Object.fromEntries(SECTIONS.map(s => [rootOf(s), {}])))
const ids = (text: string) => searchSettings(index, text).map(r => r.id)

test('finds a setting by its label, hint, key and section', () => {
  assert.equal(ids('Relying party')[0], 'auth.webauthn.rp_id')
  assert.ok(ids('icloud keychain').includes('auth.mfa.admin_device_bound_only'))
  assert.equal(ids('refresh_token_expiry_days')[0], 'auth.refresh_token_expiry_days')
  assert.ok(ids('pool_size').includes('database.pool_size'))
  assert.ok(ids('s3 gateway port').includes('s3_gateway.port'))
  assert.ok(ids('logging sync').includes('logging.levels.subsystem_levels.sync'))
})

test('a section is found too, also one whose settings are on another page or in a control of its own', () => {
  assert.equal(ids('trash')[0], 'trash')
  assert.ok(ids('smtp').includes('email'))
  assert.ok(ids('disk space').includes('trash'))
})

test('every word has to match, in any order and case', () => {
  assert.deepEqual(ids('PORT console api'), ids('console api port'))
  assert.equal(ids('console api port')[0], 'websocket_server.port')
  assert.deepEqual(ids('port nonsenseword'), [])
  assert.deepEqual(ids('   '), [])
  assert.deepEqual(ids('›'), [])
})

test('a match in the label comes before one in a hint', () => {
  const found = ids('passkey')
  const [label, hint] = [found.indexOf('auth.mfa.admin_webauthn_only'), found.indexOf('auth.identity_check.all_vaults')]
  assert.ok(label >= 0 && hint > label, found.join())
})

test('a result leads to the setting on its group’s page', () => {
  const [port] = searchSettings(index, 'console api port')
  assert.equal(port.href, '/settings/network#setting-websocket_server.port')
  assert.deepEqual(port.where, ['Network', 'Console API'])
  assert.equal(searchSettings(index, 'public addresses')[0].href, '/settings/network#public_addresses')
})
