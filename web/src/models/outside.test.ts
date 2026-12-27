import assert from 'node:assert/strict'
import { test } from 'node:test'
import { alarmKey, alarmText, fileNote, headline, isPressing, jab, keptText, missingText, untilText } from './outside.ts'

const size = (bytes: number) => `${bytes} B`
const event = { id: 3, files: 14, changed: 9, deleted: 3, both: 2, large: false, share: 1.2, kept_files: 14, kept_bytes: 38, not_here: 0, not_fetched: 0, let_go: 0, ends_at: null, held: false, limit_bytes: 25, vault_name: 'documents' }
const large = { ...event, id: 4, files: 512, deleted: 512, large: true, share: 61.4, ends_at: 90_000 }

test('a small event is told lightly, a large one never', () => {
  assert.equal(headline(event), '14 files changed in this bucket, and it wasn’t us.')
  assert.notEqual(jab(event), '')
  assert.match(headline(large), /^512 files were deleted in this bucket, not through Vaulthalla\. That is 61% of this vault\.$/)
  assert.equal(jab(large), '')
})

test('what is kept, until when, and what is not', () => {
  assert.equal(keptText(event, size), 'We followed along and kept your versions: 38 B.')
  assert.match(untilText(event, size), /until you decide/)
  assert.match(untilText({ ...event, held: true }, size), /as asked/)
  assert.match(untilText(large, size), /more than the 25 B/)
  assert.equal(untilText({ ...event, kept_files: 0 }, size), '')
  assert.deepEqual(missingText(event), [])
  assert.equal(missingText({ not_here: 1, not_fetched: 2, let_go: 1 }).length, 3)
  assert.match(fileNote({ state: 'not_fetched', now: 'server', what: 'both', in_between: 0 }), /could not be kept/)
  assert.match(fileNote({ state: 'let_go', now: 'bucket', what: 'changed', in_between: 0 }), /Your version had to make room/)
  assert.match(fileNote({ state: 'let_go', now: 'server', what: 'both', in_between: 0 }), /The bucket’s had to make room/)
})

test('the banner: only for what is pressing, and back when it changes', () => {
  assert.equal(isPressing(event), false)
  assert.equal(isPressing(large), true)
  assert.equal(isPressing({ ...event, ends_at: 5, kept_files: 0 }), false)
  assert.equal(alarmText([large], 90_000 - 21 * 3600), '512 files of the vault documents were changed or deleted in the bucket, not through Vaulthalla. The versions from before are gone in 21 hours unless you decide.')
  assert.match(alarmText([large], 90_000 - 60), /in less than an hour/)
  assert.match(alarmText([large, { ...large, vault_name: 'reels' }], 0), /^Many files of 2 vaults/)
  assert.notEqual(alarmKey([{ id: 4, ends_at: null }]), alarmKey([large]))
})
