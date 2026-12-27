import assert from 'node:assert/strict'
import { test } from 'node:test'
import { doneText, fateOf, giveOwnNames, incomingText, keptNote, leastKept, noteOf, ownDate, summaryOf, summaryText, thereText, titleOf, type ReplaceCheck, type Taken } from './replace.ts'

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
  assert.equal(doneText([taken(), taken({ too_large: true })], 'trash'), 'Replaced 2 files, and put what was here into the trash. The old content of 1 file is gone for good.')
  assert.equal(doneText([taken({ too_large: true })], 'trash'), 'Replaced 1 file. Its old content is gone for good.')
  assert.equal(doneText([taken(), taken()], 'nothing'), 'Replaced 2 files. Their old content is gone for good.')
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

test('a date no file can have is not known, and refuses nothing', () => {
  assert.equal(ownDate(1_795_650_000_999), 1_795_650_000)
  assert.equal(ownDate(253_402_300_799_999), 253_402_300_799)
  for (const odd of [0, -1, 253_402_300_800_000, 910_692_730_085_000, NaN]) assert.equal(ownDate(odd), null)
})

test('names given in parts are kept apart from all of the upload', async () => {
  const names = ['x/a.jpg', 'x/a (2).jpg', 'b', 'b', 'c.txt']
  const checks = [
    check({ name: names[0], free_name: 'x/a (2).jpg' }),
    check({ name: names[1], there: 'nothing', free_name: null }),
    check({ name: names[2], free_name: 'b (2)' }),
    check({ name: names[3], free_name: 'b (2)' }),
    check({ name: names[4], free_name: 'c (2).txt' }),
  ]
  const asked: string[] = []
  await giveOwnNames(checks, names, async name => {
    asked.push(name)
    return name !== 'x/a (3).jpg' // somebody has it on the server
  })
  assert.deepEqual(checks.map(c => c.free_name), ['x/a (4).jpg', null, 'b (2)', 'b (3)', 'c (2).txt'])
  assert.deepEqual(asked, ['x/a (3).jpg', 'x/a (4).jpg', 'b (3)'])
})

test('of an upload checked in parts the least is said', () => {
  const kept = { kept: 'version' as const, kept_seconds: 86400, low_space: false, ask: false, asks: false, may_keep_versions: false }
  assert.equal(leastKept(kept, kept).kept, 'version')
  assert.deepEqual(leastKept({ ...kept, kept: 'trash', low_space: true, ask: true }, kept), { ...kept, kept: 'trash', low_space: true, ask: true })
  assert.equal(leastKept({ ...kept, kept: 'trash' }, { ...kept, kept: 'nothing' }).kept, 'nothing')
})
