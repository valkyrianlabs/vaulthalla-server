import assert from 'node:assert/strict'
import { test } from 'node:test'
import { doneText, fateOf, incomingText, keptNote, noteOf, summaryOf, summaryText, thereText, titleOf, type ReplaceCheck, type Taken } from './replace.ts'

const check = (over: Partial<ReplaceCheck> = {}): ReplaceCheck => ({
  name: 'report.pdf', there: 'file', content_version: '"g1-aa"', size_bytes: 2048, stored_at: 1_795_700_000, modified_at: 1_795_600_000,
  may_replace: true, refusal: null, comparable: false, same: null, same_since: null, too_large: false, older: false, free_name: 'report (2).pdf', ...over,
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
  const trash = { kept: 'trash' as const, kept_seconds: 86400, low_space: false }
  assert.match(keptNote(trash, 1).text, /The file here goes to the trash .* 24 hours\.$/)
  assert.equal(keptNote(trash, 1).tone, 'info')
  assert.match(keptNote({ ...trash, kept: 'version' }, 2).text, /The files here stay as an earlier version/)
  assert.match(keptNote({ ...trash, kept: 'nothing' }, 2).text, /no trash: the files here are gone for good/)
  assert.deepEqual(keptNote(trash, 1, 1), { tone: 'warn', text: 'The file here is too large for the trash, and gone for good once replaced.' })
  assert.match(keptNote(trash, 3, 1).text, /can be restored for 24 hours\. 1 file is too large for it/)
  assert.match(keptNote({ ...trash, low_space: true }, 1).text, /low on disk space, so it may leave the trash early/)
})

test('many files in a few sentences', () => {
  const all = [taken({ too_large: true }), taken({ same: 'now' }), taken({ same: 'earlier', same_since: 1, older: true }), taken({ older: true }), taken({ may_replace: false, there: 'folder' })]
  assert.deepEqual(summaryOf(all), { replaceable: 4, same: 1, earlier: 1, older: 1, large: 1, fixed: 1 })
  assert.equal(summaryText(summaryOf(all)).length, 4)
  assert.equal(titleOf(all), '5 files are already here')
  assert.equal(titleOf([taken({ name: 'photos/a.jpg' })]), '“a.jpg” is already here')
})

test('what is said afterwards when nobody was asked', () => {
  assert.equal(doneText([taken()], 'trash'), 'Replaced 1 file, and put what was here into the trash.')
  assert.equal(
    doneText([taken({ older: true }), taken(), taken({ may_replace: false, there: 'folder' })], 'version'),
    'Replaced 2 files, and kept what was here as earlier versions. 1 file was older than what was here. 1 file couldn’t replace what is here, and is beside it.',
  )
})

test('what each answer does', () => {
  assert.deepEqual(fateOf(check({ there: 'nothing' }), 'replace'), { do: 'send' })
  assert.deepEqual(fateOf(check(), 'replace'), { do: 'replace', version: '"g1-aa"' })
  assert.deepEqual(fateOf(check({ same: 'now' }), 'replace'), { do: 'nothing' })
  assert.deepEqual(fateOf(check(), 'both'), { do: 'rename', name: 'report (2).pdf' })
  assert.deepEqual(fateOf(check({ may_replace: false }), 'replace'), { do: 'rename', name: 'report (2).pdf' })
})
