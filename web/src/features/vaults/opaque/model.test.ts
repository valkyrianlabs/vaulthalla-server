import { test } from 'node:test'
import assert from 'node:assert/strict'
import { allCopy, OPAQUE_COPY } from './copy.ts'
import {
  dumpCommand,
  generationText,
  hostsOpaqueVaults,
  objectsText,
  retentionText,
  sortVaults,
  type OpaqueVault,
} from './model.ts'

const vault = (over: Partial<OpaqueVault> = {}): OpaqueVault => ({
  vault_id: 12,
  vault_uid: 'AAAAAAAAAAAAAAAAAAAAAAAAAA',
  display_name: 'Finance',
  key_owner: { node_id: 'node-a', key_fingerprint: 'fp-a' },
  storage_bytes: 4096,
  object_count: 3,
  staged_count: 0,
  last_generation: null,
  retention: { owner: 5, effective: 5 },
  created_at: 1_800_000_000,
  closed_at: null,
  discard_at: null,
  ...over,
})

test('the one action is the CLI dump, written where the CLI runs', () => {
  assert.equal(dumpCommand(vault()), 'vh vault opaque dump 12 ./opaque-vault-12.tar')
})

test('objects say how many are not in a manifest generation yet', () => {
  assert.equal(objectsText(vault()), '3')
  assert.equal(objectsText(vault({ object_count: 5, staged_count: 2 })), '5 (2 not in a manifest generation yet)')
})

test('the last generation reads as its number and when it arrived, or none yet', () => {
  assert.equal(generationText(vault()), OPAQUE_COPY.noGeneration)
  const text = generationText(
    vault({ last_generation: { generation: 7, parent_hash: 'a'.repeat(64), hash: 'b'.repeat(64), size: 10, received_at: 1_800_000_000 } }),
  )
  assert.match(text, /^7, received /)
  assert.doesNotMatch(text, /—/)
})

test('generations kept read as the number kept, and the key owner\'s when this server keeps fewer', () => {
  assert.equal(retentionText(vault()), '5')
  assert.equal(retentionText(vault({ retention: { owner: 10, effective: 5 } })), '5 (key owner asks for 10)')
})

test('vaults are listed by name, then number', () => {
  const rows = sortVaults([vault({ vault_id: 3, display_name: 'b' }), vault({ vault_id: 2, display_name: 'a' }), vault({ vault_id: 1, display_name: 'b' })])
  assert.deepEqual(rows.map(r => r.vault_id), [2, 1, 3])
})

test('the copy promises read-outs and the dump, nothing a keyless server cannot do', () => {
  assert.match(OPAQUE_COPY.description, /holds no usable keys/)
  for (const text of allCopy()) assert.doesNotMatch(text, /sealed vault/i, 'the superseded term')
  for (const text of allCopy()) {
    assert.doesNotMatch(text, /\b(open|browse|preview|share|decrypt|restore|delete|remove)\b/i, text)
  }
})

test('the storage page shows opaque vaults only while some are hosted', () => {
  assert.equal(hostsOpaqueVaults(2), true)
  assert.equal(hostsOpaqueVaults(0), false, 'none at zero')
  assert.equal(hostsOpaqueVaults(null), false, 'none while unknown')
  assert.equal(hostsOpaqueVaults(undefined), false, 'none from an older server')
  assert.equal(hostsOpaqueVaults(Number.NaN), false)
})
