import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fateOf, incomingText, keptText, noteOf, summaryOf, summaryText, thereText, titleOf, type ReplaceCheck, type Taken } from './replace.ts'

const check = (over: Partial<ReplaceCheck> = {}): ReplaceCheck => ({
  name: 'report.pdf', there: 'file', content_version: '"g1-aa"', size_bytes: 2048, stored_at: 1_795_700_000, modified_at: 1_795_600_000,
  may_replace: true, refusal: null, comparable: false, same: null, same_since: null, older: false, free_name: 'report (2).pdf', ...over,
})
const taken = (over: Partial<ReplaceCheck> = {}): Taken => ({ check: check(over), size: 1024, modified: 1_795_650_000_000 })

test('only a file’s own date stands as changed', () => {
  assert.match(thereText(check()), /^2.00 KB · changed /)
  assert.match(thereText(check({ modified_at: null })), /^2.00 KB · uploaded /)
  assert.match(incomingText(taken()), /^1.00 KB · changed /)
  assert.equal(incomingText({ size: 1024, modified: 0 }), '1.00 KB')
})

test('what is said of one file', () => {
  assert.equal(noteOf(taken()), null)
  assert.equal(noteOf(taken({ same: 'now' }))?.tone, 'info')
  assert.match(noteOf(taken({ same: 'earlier', same_since: 1_795_000_000, older: true }))?.text ?? '', /This is the version from /)
  assert.match(noteOf(taken({ older: true }))?.text ?? '', /Older than/)
  assert.match(noteOf(taken({ may_replace: false, refusal: 'a folder has this name' }))?.text ?? '', /a folder has this name/)
})

test('where the content goes', () => {
  assert.match(keptText({ kept: 'trash', kept_seconds: 86400 }, 1), /The file here goes to the trash .* 24 hours/)
  assert.match(keptText({ kept: 'version', kept_seconds: 0 }, 2), /The files here stay as an earlier version/)
  assert.match(keptText({ kept: 'nothing', kept_seconds: 0 }, 2), /no trash: the files here are gone for good/)
})

test('many files in a few sentences', () => {
  const all = [taken(), taken({ same: 'now' }), taken({ same: 'earlier', same_since: 1, older: true }), taken({ older: true }), taken({ may_replace: false, there: 'folder' })]
  assert.deepEqual(summaryOf(all), { replaceable: 4, same: 1, earlier: 1, older: 1, fixed: 1 })
  assert.equal(summaryText(summaryOf(all)).length, 4)
  assert.equal(titleOf(all), '5 files are already here')
  assert.equal(titleOf([taken({ name: 'photos/a.jpg' })]), '“a.jpg” is already here')
})

test('what each answer does', () => {
  assert.deepEqual(fateOf(check({ there: 'nothing' }), 'replace'), { do: 'send' })
  assert.deepEqual(fateOf(check(), 'replace'), { do: 'replace', version: '"g1-aa"' })
  assert.deepEqual(fateOf(check({ same: 'now' }), 'replace'), { do: 'nothing' })
  assert.deepEqual(fateOf(check(), 'both'), { do: 'rename', name: 'report (2).pdf' })
  assert.deepEqual(fateOf(check({ may_replace: false }), 'replace'), { do: 'rename', name: 'report (2).pdf' })
})
