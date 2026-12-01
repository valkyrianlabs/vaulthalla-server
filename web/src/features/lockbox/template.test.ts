import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { buildPayloadJson, checkAnswers, emptyAnswers, parseTemplate } from './template.ts'

const VECTORS = JSON.parse(readFileSync(new URL('../../../../design/core/lockbox-vectors.json', import.meta.url), 'utf8')) as {
  vectors: { template: string; payload_json: string }[]
}

const base = {
  v: 1,
  title: 'Staging login',
  from: 'Ops',
  message: 'Thanks',
  fields: [
    { id: 'user', label: 'Username', kind: 'username', required: true },
    { id: 'pass', label: 'Password', kind: 'password', hint: 'Case sensitive', required: true },
    { id: 'notes', label: 'Notes', kind: 'note' },
  ],
  allow_extra: true,
  allow_note: true,
}
const raw = (patch: Record<string, unknown> = {}) => JSON.stringify({ ...base, ...patch })

test('every vector template parses', () => {
  for (const vector of VECTORS.vectors) assert.equal(parseTemplate(vector.template).v, 1)
})

test('a template parses with defaults for optional members', () => {
  const t = parseTemplate(raw({ from: undefined, message: undefined }))
  assert.equal(t.from, '')
  assert.equal(t.message, '')
  assert.deepEqual(t.fields[2], { id: 'notes', label: 'Notes', kind: 'note', hint: '', required: false })
})

test('templates outside the spec limits are refused', () => {
  const bad: Record<string, unknown>[] = [
    { v: 2 },
    { title: '' },
    { title: 'x'.repeat(121) },
    { from: 'x'.repeat(121) },
    { message: 'x'.repeat(2001) },
    { fields: [] },
    { fields: Array.from({ length: 33 }, (_, i) => ({ id: `f${i}`, label: 'L', kind: 'text' })) },
    { fields: [{ id: 'Bad', label: 'L', kind: 'text' }] },
    { fields: [{ id: 'a', label: 'L', kind: 'text' }, { id: 'a', label: 'M', kind: 'text' }] },
    { fields: [{ id: 'a', label: '', kind: 'text' }] },
    { fields: [{ id: 'a', label: 'x'.repeat(81), kind: 'text' }] },
    { fields: [{ id: 'a', label: 'L', kind: 'text', hint: 'x'.repeat(201) }] },
    { fields: [{ id: 'a', label: 'L', kind: 'email' }] },
    { fields: [{ id: 'a', label: 'L', kind: 'text', placeholder: 'p' }] },
    { fields: [{ id: 'a', label: 'L', kind: 'text', required: 'yes' }] },
    { allow_note: 1 },
    { theme: 'dark' },
  ]
  for (const patch of bad) assert.throws(() => parseTemplate(raw(patch)), JSON.stringify(patch))
  assert.throws(() => parseTemplate('not json'))
  assert.throws(() => parseTemplate('[]'))
  assert.throws(() => parseTemplate(raw({ message: 'é'.repeat(2000), title: 'x'.repeat(120), from: 'é'.repeat(120) }) + ' '.repeat(16 * 1024)))
})

test('lengths count characters, not UTF-16 units', () => {
  assert.equal(parseTemplate(raw({ title: '🔐'.repeat(120) })).title.length, 240)
})

test('the payload keeps template fields only and leaves out empty optional ones', () => {
  const t = parseTemplate(raw())
  const json = buildPayloadJson(t, { fields: { user: 'admin', pass: 'p@ss "quoted"', notes: '', rogue: 'x' }, extra: [], note: '' })
  assert.equal(json, '{"v":1,"fields":{"user":"admin","pass":"p@ss \\"quoted\\""}}')
})

test('extra rows and the note appear only when allowed and written', () => {
  const answers = { fields: { user: 'a', pass: 'b' }, extra: [{ label: ' PIN ', value: '1234' }, { label: '', value: '' }], note: 'hi' }
  assert.equal(
    buildPayloadJson(parseTemplate(raw()), answers),
    '{"v":1,"fields":{"user":"a","pass":"b"},"extra":[{"label":"PIN","value":"1234"}],"note":"hi"}',
  )
  assert.equal(buildPayloadJson(parseTemplate(raw({ allow_extra: false, allow_note: false })), answers), '{"v":1,"fields":{"user":"a","pass":"b"}}')
  const many = { ...answers, extra: Array.from({ length: 20 }, (_, i) => ({ label: `L${i}`, value: 'v' })) }
  assert.equal((JSON.parse(buildPayloadJson(parseTemplate(raw()), many)).extra as unknown[]).length, 16)
})

test('checkAnswers reports missing required fields, unlabelled extras and oversize answers', () => {
  const t = parseTemplate(raw())
  assert.deepEqual(checkAnswers(t, emptyAnswers()), [
    { kind: 'required', fieldId: 'user' },
    { kind: 'required', fieldId: 'pass' },
  ])
  assert.deepEqual(checkAnswers(t, { fields: { user: 'a', pass: 'b' }, extra: [{ label: '', value: 'v' }], note: '' }), [{ kind: 'extra_label', index: 0 }])
  assert.deepEqual(checkAnswers(t, { fields: { user: 'a', pass: 'b' }, extra: [], note: 'x'.repeat(70_000) }), [{ kind: 'too_large' }])
  assert.deepEqual(checkAnswers(t, { fields: { user: 'a', pass: 'b' }, extra: [], note: '' }), [])
})
