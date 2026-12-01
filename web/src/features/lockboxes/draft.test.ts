import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseTemplate } from '../lockbox/template.ts'
import {
  PRESETS,
  applyPreset,
  buildTemplate,
  draftFromTemplate,
  draftProblems,
  emptyDraft,
  hasProblems,
  moveField,
  newField,
  type Draft,
} from './draft.ts'

const draft = (patch: Partial<Draft> = {}): Draft => ({ ...emptyDraft('Ops'), title: 'Staging login', ...patch })

test('builds the template the public page accepts, ids by position, hints only when given', () => {
  const raw = buildTemplate(
    draft({
      message: '  Thanks!  ',
      fields: [
        newField({ label: ' User ', kind: 'username', required: true }),
        newField({ label: 'Password', kind: 'password', hint: 'Case sensitive' }),
      ],
      allowExtra: true,
    }),
  )
  assert.equal(
    raw,
    '{"v":1,"title":"Staging login","from":"Ops","message":"Thanks!","fields":[{"id":"f1","label":"User","kind":"username","required":true},{"id":"f2","label":"Password","kind":"password","hint":"Case sensitive","required":false}],"allow_extra":true,"allow_note":true}',
  )
  const parsed = parseTemplate(raw)
  assert.deepEqual(
    parsed.fields.map(f => f.id),
    ['f1', 'f2'],
  )
})

test('problems: title, labels, limits and size', () => {
  assert.equal(hasProblems(draftProblems(draft())), false)
  const p = draftProblems(draft({ title: ' ', fields: [newField({ label: '' })] }))
  assert.ok(p.title)
  assert.equal(Object.keys(p.field).length, 1)
  assert.ok(draftProblems(draft({ title: 'x'.repeat(121) })).title)
  assert.ok(draftProblems(draft({ message: 'x'.repeat(2001) })).message)
  assert.ok(draftProblems(draft({ fields: [] })).fields)
  assert.ok(draftProblems(draft({ fields: Array.from({ length: 33 }, (_, i) => newField({ label: `F${i}` })) })).fields)
  // 32 fields with the longest (multi-byte) hints fit the field limits but not the 16 KiB template.
  const big = Array.from({ length: 32 }, (_, i) =>
    newField({ label: `Field ${i}`.padEnd(80, 'x'), hint: '€'.repeat(200) }),
  )
  const sized = draftProblems(draft({ message: 'm'.repeat(2000), fields: big }))
  assert.ok(sized.size)
  assert.ok(hasProblems(sized))
})

test('presets replace the untouched starter, append otherwise, and fill an empty title', () => {
  const login = PRESETS.find(p => p.id === 'website')!
  const fromStart = applyPreset(emptyDraft('Ops'), login)
  assert.equal(fromStart.title, 'Website login')
  assert.deepEqual(
    fromStart.fields.map(f => f.label),
    ['Website', 'Username', 'Password'],
  )
  const wifi = PRESETS.find(p => p.id === 'wifi')!
  const appended = applyPreset({ ...fromStart, title: 'Office' }, wifi)
  assert.equal(appended.title, 'Office')
  assert.equal(appended.fields.length, 5)
  for (const preset of PRESETS) assert.doesNotThrow(() => buildTemplate(applyPreset(emptyDraft(), preset)), preset.id)
  assert.deepEqual(
    PRESETS.map(p => p.label),
    ['Website login', 'API key', 'Database', 'SFTP / SSH', 'Wi-Fi'],
  )
})

test('moveField reorders within bounds', () => {
  const fields = [newField({ label: 'a' }), newField({ label: 'b' }), newField({ label: 'c' })]
  assert.deepEqual(
    moveField(fields, 0, 1).map(f => f.label),
    ['b', 'a', 'c'],
  )
  assert.deepEqual(
    moveField(fields, 2, -1).map(f => f.label),
    ['a', 'c', 'b'],
  )
  assert.equal(moveField(fields, 0, -1), fields)
  assert.equal(moveField(fields, 2, 1), fields)
})

test('send again: a stored template becomes the same request', () => {
  const raw = buildTemplate(applyPreset(draft({ message: 'Hello' }), PRESETS.find(p => p.id === 'database')!))
  const again = draftFromTemplate(raw)
  assert.equal(again.title, 'Staging login')
  assert.equal(again.message, 'Hello')
  assert.equal(buildTemplate(again), raw)
})
