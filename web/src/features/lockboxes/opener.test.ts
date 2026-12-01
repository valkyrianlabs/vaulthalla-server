import { test } from 'node:test'
import assert from 'node:assert/strict'
import { seal, toBase64 } from '../lockbox/seal.ts'
import { buildPayloadJson, parseTemplate } from '../lockbox/template.ts'
import { createOpener, WrapError } from './wrap.ts'
import { fromBase64, openSealed, readPayload, TemplateChangedError } from './opener.ts'

const ID = '0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c40'
const TEMPLATE = JSON.stringify({
  v: 1,
  title: 'Staging admin',
  from: 'Ops',
  message: '',
  fields: [
    { id: 'f1', label: 'Username', kind: 'username', required: true },
    { id: 'f2', label: 'Password', kind: 'password', required: true },
    { id: 'f3', label: 'Notes', kind: 'note', required: false },
  ],
  allow_extra: true,
  allow_note: true,
})
const SECRET = { kind: 'passphrase', passphrase: 'a long enough passphrase' } as const

const setup = async (template = TEMPLATE) => {
  const opener = await createOpener(template, SECRET)
  const lockbox = { id: ID, template, opener_wrap: opener.wrap, opener_key_sha256: opener.keySha256 }
  const sealFor = async (sealedTemplate: string, lockboxId = ID) => {
    const payload = buildPayloadJson(parseTemplate(sealedTemplate), {
      fields: { f1: 'admin', f2: 'hunter2 ünïcode' },
      extra: [{ label: 'Port', value: '2222' }],
      note: 'Rotate after use',
    })
    return toBase64(await seal({ recipientKey: opener.publicKey, lockboxId, template: sealedTemplate, payload }))
  }
  return { opener, lockbox, sealFor }
}

test('opens what the client sealed, in the template order, collecting only after the key unlocked', async () => {
  const { lockbox, sealFor } = await setup()
  const envelope = await sealFor(TEMPLATE)
  let collects = 0
  const opened = await openSealed(lockbox, SECRET, async () => {
    collects++
    return envelope
  })
  assert.equal(collects, 1)
  assert.deepEqual(opened.answers, [
    { id: 'f1', label: 'Username', kind: 'username', value: 'admin' },
    { id: 'f2', label: 'Password', kind: 'password', value: 'hunter2 ünïcode' },
  ])
  assert.deepEqual(opened.skipped, ['Notes'])
  assert.deepEqual(opened.extra, [{ label: 'Port', value: '2222' }])
  assert.equal(opened.note, 'Rotate after use')
})

test('a wrong passphrase never collects', async () => {
  const { lockbox } = await setup()
  let collects = 0
  await assert.rejects(
    openSealed(lockbox, { kind: 'passphrase', passphrase: 'not the passphrase' }, async () => {
      collects++
      return ''
    }),
    (error: unknown) => error instanceof WrapError && error.code === 'wrong_secret',
  )
  assert.equal(collects, 0)
})

test('a question changed on the server is refused', async () => {
  const { lockbox, sealFor } = await setup()
  const changed = TEMPLATE.replace('Staging admin', 'Bank login')
  // The node serves a changed template to the client and the opener alike: the envelope matches it, the wrap doesn't.
  const envelope = await sealFor(changed)
  await assert.rejects(openSealed({ ...lockbox, template: changed }, SECRET, envelope), TemplateChangedError)
  // The node serves the right template to the opener but the client answered another one: the envelope's hash differs.
  await assert.rejects(openSealed(lockbox, SECRET, envelope), TemplateChangedError)
})

test("another lockbox's envelope is refused", async () => {
  const { lockbox, sealFor } = await setup()
  const envelope = await sealFor(TEMPLATE, '11111111-2222-4333-8444-555555555555')
  await assert.rejects(openSealed(lockbox, SECRET, envelope), /another lockbox/)
})

test('fromBase64 is strict', () => {
  assert.deepEqual(fromBase64('AAEC'), new Uint8Array([0, 1, 2]))
  assert.throws(() => fromBase64('AAE'))
  assert.throws(() => fromBase64('AA-C'))
})

test('readPayload keeps fields the template does not name and drops empty rows', () => {
  const template = parseTemplate(TEMPLATE)
  const opened = readPayload(
    JSON.stringify({
      v: 1,
      fields: { f2: 'pw', stray: 'x' },
      extra: [{ label: '', value: '' }, { label: 'A', value: '1' }, 5],
    }),
    template,
  )
  assert.deepEqual(
    opened.answers.map(a => [a.label, a.value]),
    [
      ['Password', 'pw'],
      ['stray', 'x'],
    ],
  )
  assert.deepEqual(opened.skipped, ['Username', 'Notes'])
  assert.deepEqual(opened.extra, [{ label: 'A', value: '1' }])
  assert.equal(opened.note, '')
  assert.throws(() => readPayload('{"v":2,"fields":{}}', template))
  assert.throws(() => readPayload('nope', template))
})
