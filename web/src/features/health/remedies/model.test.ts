import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fixesOf, fixText, placeOf, type Fix } from './model.ts'

const base: Fix = {
  rule: 'outage_cleared', title: 'An outage is over', state: 'fixed', vault_id: 7, vault_name: 'photos', remote_id: 3, remote_name: null,
  finding: 'system.storage.sync_failing', run_id: 40, automatic: true, by: null, at: 100, text: 'the provider answered again, so the sync ran at once',
  note: null, after: null, said: '', button: null, can_apply: false,
}
const when = () => '14:03'

test('each state is a sentence with its time', () => {
  assert.equal(fixText(base, when), 'Fixed by itself at 14:03: the provider answered again, so the sync ran at once.')
  assert.equal(fixText({ ...base, automatic: false, by: 'anna' }, when), 'Fixed at 14:03 by anna: the provider answered again, so the sync ran at once.')
  const tried = { ...base, state: 'not_helped' as const, text: 'sign in to AWS again and sync at once' }
  assert.equal(fixText(tried, when), 'Tried at 14:03 to sign in to AWS again and sync at once. It did not help.')
  assert.equal(fixText({ ...tried, note: 'AWS refused it' }, when), 'Tried at 14:03 to sign in to AWS again and sync at once. It did not help: AWS refused it.')
  assert.equal(fixText({ ...tried, after: 'The next sync stopped for another reason: The bucket refused access.' }, when), 'Tried at 14:03 to sign in to AWS again and sync at once. It did not help. The next sync stopped for another reason: The bucket refused access.')
  assert.equal(fixText({ ...tried, state: 'trying' }, when), 'Trying since 14:03 to sign in to AWS again and sync at once.')
  assert.equal(fixText({ ...base, state: 'offered', at: null, text: 'The sync can be ended.' }, when), 'The sync can be ended.')
})

test('a finding has its own, one that is over what fixed it, and an older server none', () => {
  assert.deepEqual(fixesOf({ fixes: [base] }, 'x', []), [base])
  assert.deepEqual(fixesOf({}, 'x', [base]), [])
  assert.deepEqual(fixesOf(undefined, base.finding, [base, { ...base, finding: 'other' }]), [base])
  assert.deepEqual(fixesOf(undefined, base.finding, undefined), [])
})

test('the vault is named only where there are several', () => {
  const other = { ...base, vault_id: 8, vault_name: 'music', remote_name: 'Backup' }
  assert.equal(placeOf(base, [base]), null)
  assert.equal(placeOf(other, [base, other]), 'music, Backup')
})
