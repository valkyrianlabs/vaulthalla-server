import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  BUCKETS,
  HEADER_LENGTH,
  TAG_LENGTH,
  bucketFor,
  ephemeralFromPkcs8,
  fromHex,
  generateEphemeral,
  importPrivateKey,
  open,
  padPlaintext,
  parseEnvelope,
  pkcs8FromScalar,
  publicKeyOf,
  seal,
  templateHash,
  toBase64,
  toHex,
  unpadPlaintext,
} from './seal.ts'

interface Vector {
  name: string
  lockbox_id: string
  template: string
  template_sha256_hex: string
  payload_json: string
  bucket: number
  ephemeral_private_scalar_hex: string
  ephemeral_private_pkcs8_hex: string
  ephemeral_public_hex: string
  envelope_hex: string
}
interface Negative {
  name: string
  lockbox_id: string
  template: string
  envelope_hex: string
  expect: 'structure' | 'lockbox_mismatch' | 'template_mismatch' | 'decrypt_failed'
}
interface Vectors {
  recipient_private_scalar_hex: string
  recipient_private_pkcs8_hex: string
  recipient_public_hex: string
  vectors: Vector[]
  negative: Negative[]
}

const VECTORS: Vectors = JSON.parse(readFileSync(new URL('../../../../design/core/lockbox-vectors.json', import.meta.url), 'utf8'))
const recipientPublic = fromHex(VECTORS.recipient_public_hex)
const recipientPrivate = () => importPrivateKey(fromHex(VECTORS.recipient_private_pkcs8_hex))

test('the vectors cover at least two bucket sizes and the negative cases', () => {
  assert.ok(new Set(VECTORS.vectors.map(v => v.bucket)).size >= 2)
  const expects = new Set(VECTORS.negative.map(n => n.expect))
  for (const reason of ['template_mismatch', 'decrypt_failed', 'structure'] as const) assert.ok(expects.has(reason), reason)
})

test('the recipient key in the vectors is the one its scalar gives', async () => {
  const fromScalar = await importPrivateKey(pkcs8FromScalar(fromHex(VECTORS.recipient_private_scalar_hex)), true)
  assert.equal(toHex(await publicKeyOf(fromScalar)), VECTORS.recipient_public_hex)
})

for (const vector of VECTORS.vectors) {
  test(`seal reproduces vector ${vector.name} byte for byte`, async () => {
    const ephemeral = await ephemeralFromPkcs8(fromHex(vector.ephemeral_private_pkcs8_hex))
    assert.equal(toHex(ephemeral.publicKey), vector.ephemeral_public_hex)
    const fromScalar = await ephemeralFromPkcs8(pkcs8FromScalar(fromHex(vector.ephemeral_private_scalar_hex)))
    assert.equal(toHex(fromScalar.publicKey), vector.ephemeral_public_hex)

    assert.equal(toHex(await templateHash(vector.template)), vector.template_sha256_hex)
    const envelope = await seal({ recipientKey: recipientPublic, lockboxId: vector.lockbox_id, template: vector.template, payload: vector.payload_json, ephemeral })
    assert.equal(toHex(envelope), vector.envelope_hex)
    assert.equal(parseEnvelope(envelope).bucket, vector.bucket)
  })

  test(`open returns the payload of vector ${vector.name}`, async () => {
    const text = await open({
      envelope: fromHex(vector.envelope_hex),
      privateKey: await recipientPrivate(),
      recipientKey: recipientPublic,
      lockboxId: vector.lockbox_id,
      template: vector.template,
    })
    assert.equal(text, vector.payload_json)
  })
}

const reasonOf = (message: string) =>
  /another lockbox/.test(message) ? 'lockbox_mismatch'
  : /different template/.test(message) ? 'template_mismatch'
  : /does not open|recipient key/.test(message) ? 'decrypt_failed'
  : 'structure'

for (const negative of VECTORS.negative) {
  test(`open refuses ${negative.name} (${negative.expect})`, async () => {
    await assert.rejects(
      open({
        envelope: fromHex(negative.envelope_hex),
        privateKey: await recipientPrivate(),
        recipientKey: recipientPublic,
        lockboxId: negative.lockbox_id,
        template: negative.template,
      }),
      (error: Error) => {
        assert.equal(reasonOf(error.message), negative.expect, error.message)
        return true
      },
    )
  })
}

test('seal and open round-trip with a fresh ephemeral key, which differs every time', async () => {
  const recipient = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair
  const recipientKey = new Uint8Array(await crypto.subtle.exportKey('raw', recipient.publicKey))
  const input = { recipientKey, lockboxId: '11111111-2222-4333-8444-555555555555', template: '{"v":1}', payload: '{"v":1,"fields":{"a":"ü"}}' }
  const a = await seal(input)
  const b = await seal(input)
  assert.notEqual(toHex(a), toHex(b))
  for (const envelope of [a, b])
    assert.equal(await open({ envelope, privateKey: recipient.privateKey, recipientKey, lockboxId: input.lockboxId.toUpperCase(), template: input.template }), input.payload)
})

test('the header binds the lockbox id and the exact template bytes', async () => {
  const eph = await generateEphemeral()
  const template = '{"v":1,"title":"t"}'
  const envelope = await seal({ recipientKey: recipientPublic, lockboxId: VECTORS.vectors[0].lockbox_id, template, payload: '{}', ephemeral: eph })
  const header = parseEnvelope(envelope)
  assert.equal(header.lockboxId, VECTORS.vectors[0].lockbox_id)
  assert.equal(toHex(header.templateSha256), toHex(await templateHash(template)))
  assert.notEqual(toHex(header.templateSha256), toHex(await templateHash('{"v":1, "title":"t"}')))
  assert.equal(toHex(header.ephemeralPublicKey), toHex(eph.publicKey))
})

test('padding picks the smallest bucket that fits and round-trips', () => {
  assert.equal(bucketFor(0), 1024)
  assert.equal(bucketFor(1020), 1024)
  assert.equal(bucketFor(1021), 4096)
  assert.equal(bucketFor(4092), 4096)
  assert.equal(bucketFor(4093), 16384)
  assert.equal(bucketFor(65532), 65536)
  assert.throws(() => bucketFor(65533), RangeError)
  for (const size of [0, 1, 1020, 1021, 5000, 65532]) {
    const body = new Uint8Array(size).map((_, i) => (i % 251) + 1)
    const padded = padPlaintext(body)
    assert.ok((BUCKETS as readonly number[]).includes(padded.length))
    assert.deepEqual(unpadPlaintext(padded), body)
  }
})

test('unpadding is strict', () => {
  const padded = padPlaintext(new Uint8Array([1, 2, 3]))
  assert.throws(() => unpadPlaintext(padded.subarray(0, 1000)), /bucket/)
  const dirty = new Uint8Array(padded)
  dirty[dirty.length - 1] = 1
  assert.throws(() => unpadPlaintext(dirty), /padding/)
  const long = new Uint8Array(padded)
  new DataView(long.buffer).setUint32(0, 1021)
  assert.throws(() => unpadPlaintext(long), /length/)
})

test('envelope sizes are header + bucket + tag', async () => {
  for (const [size, bucket] of [[10, 1024], [3000, 4096], [20000, 65536]] as const) {
    const envelope = await seal({ recipientKey: recipientPublic, lockboxId: VECTORS.vectors[0].lockbox_id, template: 't', payload: new Uint8Array(size) })
    assert.equal(envelope.length, HEADER_LENGTH + bucket + TAG_LENGTH)
  }
})

test('envelopes travel as standard padded base64', () => {
  for (const vector of VECTORS.vectors) assert.equal(toBase64(fromHex(vector.envelope_hex)), Buffer.from(vector.envelope_hex, 'hex').toString('base64'))
  const big = new Uint8Array(70_000).map((_, i) => i & 0xff)
  assert.equal(toBase64(big), Buffer.from(big).toString('base64'))
})

test('seal refuses a key that is not an uncompressed P-256 point', async () => {
  const lockboxId = VECTORS.vectors[0].lockbox_id
  const bad = new Uint8Array(recipientPublic)
  bad[64] ^= 1 // off the curve
  await assert.rejects(seal({ recipientKey: bad, lockboxId, template: 't', payload: '{}' }))
  await assert.rejects(seal({ recipientKey: recipientPublic.subarray(0, 64), lockboxId, template: 't', payload: '{}' }), /recipient key/)
  const compressed = new Uint8Array(recipientPublic)
  compressed[0] = 0x02
  await assert.rejects(seal({ recipientKey: compressed, lockboxId, template: 't', payload: '{}' }), /recipient key/)
  await assert.rejects(seal({ recipientKey: recipientPublic, lockboxId: 'not-a-uuid', template: 't', payload: '{}' }), /lockbox id/)
})
