import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sha256, templateHash, toHex } from '../lockbox/seal.ts'
import { base64UrlDecode, base64UrlEncode } from '../lockbox/link.ts'
import {
  MIN_PASSPHRASE_LENGTH,
  PBKDF2_ITERATIONS,
  WrapError,
  createOpener,
  generatePassphrase,
  parseWrap,
  passphraseProblem,
  randomBytes,
  unwrapOpener,
  type WrapErrorCode,
} from './wrap.ts'

const TEMPLATE = JSON.stringify({
  v: 1,
  title: 'Login',
  from: 'Ops',
  message: '',
  fields: [{ id: 'f1', label: 'Password', kind: 'password', required: true }],
  allow_extra: false,
  allow_note: true,
})
const PASSPHRASE = 'correct horse battery staple'

const rejects = async (promise: Promise<unknown>, code: WrapErrorCode) =>
  assert.rejects(promise, (error: unknown) => error instanceof WrapError && error.code === code)

// Round-trip: the unwrapped key derives the same ECDH secret as the one the wrap was made for.
const sameKey = async (privateKey: CryptoKey, publicKey: Uint8Array) => {
  const peer = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ])) as CryptoKeyPair
  const pub = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(publicKey),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )
  const a = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, peer.privateKey, 256))
  const b = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer.publicKey }, privateKey, 256))
  assert.deepEqual(a, b)
}

const editWrap = (wrap: string, edit: (w: Record<string, unknown>) => void) => {
  const w = JSON.parse(wrap)
  edit(w)
  return JSON.stringify(w)
}

const flipFirst = (b64: string) => {
  const bytes = base64UrlDecode(b64)!
  bytes[0] ^= 1
  return base64UrlEncode(bytes)
}

test('passphrase wrap: format, round trip, and a non-extractable key', async () => {
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  assert.equal(opener.publicKey.length, 65)
  assert.equal(opener.publicKey[0], 0x04)
  assert.equal(opener.keySha256, toHex(await sha256(opener.publicKey)))
  const wrap = JSON.parse(opener.wrap)
  assert.deepEqual(Object.keys(wrap), [
    'v',
    'kind',
    'kdf',
    'iterations',
    'salt',
    'iv',
    'wrapped',
    'key_sha256',
    'template_sha256',
  ])
  assert.equal(wrap.kind, 'passphrase')
  assert.equal(wrap.kdf, 'pbkdf2-sha256')
  assert.equal(wrap.iterations, PBKDF2_ITERATIONS)
  assert.equal(base64UrlDecode(wrap.salt)!.length, 32)
  assert.equal(base64UrlDecode(wrap.iv)!.length, 12)
  assert.equal(wrap.key_sha256, base64UrlEncode(await sha256(opener.publicKey)))
  assert.ok(!opener.wrap.includes(base64UrlEncode(opener.publicKey)), 'the node never gets the recipient key itself')
  assert.equal(wrap.template_sha256, base64UrlEncode(await templateHash(TEMPLATE)))
  assert.ok(/^[\x20-\x7e]+$/.test(opener.wrap), 'printable ASCII, as the node requires')
  assert.ok(opener.wrap.length < 4096)
  assert.ok(!opener.wrap.includes('='), 'unpadded base64url')

  const unwrapped = await unwrapOpener(
    opener.wrap,
    { kind: 'passphrase', passphrase: PASSPHRASE },
    opener.keySha256.toUpperCase(),
  )
  assert.equal(unwrapped.privateKey.extractable, false)
  assert.deepEqual(unwrapped.recipientKey, opener.publicKey)
  assert.deepEqual(unwrapped.templateSha256, await templateHash(TEMPLATE))
  await sameKey(unwrapped.privateKey, opener.publicKey)
})

test('passphrases are compared after NFC normalization', async () => {
  const composed = 'café au lait, s’il vous plaît'
  const decomposed = composed.normalize('NFD')
  assert.notEqual(composed, decomposed)
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: composed })
  await unwrapOpener(opener.wrap, { kind: 'passphrase', passphrase: decomposed }, opener.keySha256)
})

test('a wrong passphrase is refused as wrong_secret', async () => {
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  await rejects(
    unwrapOpener(opener.wrap, { kind: 'passphrase', passphrase: `${PASSPHRASE}!` }, opener.keySha256),
    'wrong_secret',
  )
})

test('passkey PRF wrap: format, round trip, and a different PRF output fails', async () => {
  const prfOutput = randomBytes(32)
  const salt = randomBytes(32)
  const opener = await createOpener(TEMPLATE, { kind: 'passkey-prf', credentialId: 'Y3JlZC0x', salt, prfOutput })
  const wrap = JSON.parse(opener.wrap)
  assert.deepEqual(Object.keys(wrap), [
    'v',
    'kind',
    'credential_id',
    'salt',
    'iv',
    'wrapped',
    'key_sha256',
    'template_sha256',
  ])
  assert.equal(wrap.credential_id, 'Y3JlZC0x')
  assert.equal(wrap.salt, base64UrlEncode(salt))
  const unwrapped = await unwrapOpener(opener.wrap, { kind: 'passkey-prf', prfOutput }, opener.keySha256)
  await sameKey(unwrapped.privateKey, opener.publicKey)
  await rejects(
    unwrapOpener(opener.wrap, { kind: 'passkey-prf', prfOutput: randomBytes(32) }, opener.keySha256),
    'wrong_secret',
  )
  // The other kind of secret is refused before any work.
  await rejects(
    unwrapOpener(opener.wrap, { kind: 'passphrase', passphrase: PASSPHRASE }, opener.keySha256),
    'wrong_secret',
  )
})

test('a tampered wrap does not open', async () => {
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  const secret = { kind: 'passphrase', passphrase: PASSPHRASE } as const
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.wrapped = flipFirst(String(w.wrapped)))),
      secret,
      opener.keySha256,
    ),
    'wrong_secret',
  )
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.iv = flipFirst(String(w.iv)))),
      secret,
      opener.keySha256,
    ),
    'wrong_secret',
  )
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.salt = flipFirst(String(w.salt)))),
      secret,
      opener.keySha256,
    ),
    'wrong_secret',
  )
  // A node may not lower the work factor, and may not ask for an absurd one.
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.iterations = 1000)),
      secret,
      opener.keySha256,
    ),
    'unreadable',
  )
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.iterations = 1e9)),
      secret,
      opener.keySha256,
    ),
    'unreadable',
  )
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.extra = 1)),
      secret,
      opener.keySha256,
    ),
    'unreadable',
  )
  await rejects(unwrapOpener('not json', secret, opener.keySha256), 'unreadable')
  await rejects(unwrapOpener('', secret, opener.keySha256), 'unreadable')
})

test('AAD binding: the public key and the template hash cannot be swapped', async () => {
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  const other = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  const secret = { kind: 'passphrase', passphrase: PASSPHRASE } as const

  // Another lockbox's key in the wrap: refused against this lockbox's opener_key_sha256 before decrypting...
  const swappedKey = editWrap(opener.wrap, w => (w.key_sha256 = JSON.parse(other.wrap).key_sha256))
  await rejects(unwrapOpener(swappedKey, secret, opener.keySha256), 'wrong_key')
  // ...and even when the node also changes the recorded hash to match, the tag fails (the key's hash is in the AAD).
  await rejects(unwrapOpener(swappedKey, secret, other.keySha256), 'wrong_secret')

  // A different template hash fails the tag too: the node can't rebind a wrap to a changed question.
  const otherTemplate = base64UrlEncode(await templateHash(TEMPLATE.replace('Login', 'Bank login')))
  await rejects(
    unwrapOpener(
      editWrap(opener.wrap, w => (w.template_sha256 = otherTemplate)),
      secret,
      opener.keySha256,
    ),
    'wrong_secret',
  )

  // The wrong lockbox entirely.
  await rejects(unwrapOpener(opener.wrap, secret, other.keySha256), 'wrong_key')
})

test('parseWrap accepts both kinds and refuses unknown ones', async () => {
  const opener = await createOpener(TEMPLATE, { kind: 'passphrase', passphrase: PASSPHRASE })
  assert.equal(parseWrap(opener.wrap).kind, 'passphrase')
  assert.throws(() => parseWrap(editWrap(opener.wrap, w => (w.kind = 'pin'))), WrapError)
  assert.throws(() => parseWrap(editWrap(opener.wrap, w => (w.v = 2))), WrapError)
  assert.throws(() => parseWrap(editWrap(opener.wrap, w => (w.kdf = 'scrypt'))), WrapError)
  assert.throws(
    () => parseWrap(editWrap(opener.wrap, w => (w.key_sha256 = base64UrlEncode(new Uint8Array(31))))),
    WrapError,
  )
  assert.throws(() => parseWrap('x'.repeat(5000)), WrapError)
})

test('passphrase rules and the generated passphrase', () => {
  assert.equal(passphraseProblem('short'), `Use at least ${MIN_PASSPHRASE_LENGTH} characters.`)
  assert.equal(passphraseProblem('a'.repeat(11)), `Use at least ${MIN_PASSPHRASE_LENGTH} characters.`)
  assert.equal(passphraseProblem('a'.repeat(12)), null)
  // Characters, not UTF-16 units: 12 emoji are 12 characters.
  assert.equal(passphraseProblem('🔐'.repeat(11)), `Use at least ${MIN_PASSPHRASE_LENGTH} characters.`)
  const seen = new Set<string>()
  for (let i = 0; i < 50; i++) {
    const p = generatePassphrase()
    assert.match(p, /^[0-9a-hjkmnp-tv-z]{5}(-[0-9a-hjkmnp-tv-z]{5}){4}$/)
    assert.equal(passphraseProblem(p), null)
    seen.add(p)
  }
  assert.equal(seen.size, 50)
})
