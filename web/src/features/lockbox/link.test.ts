import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { base64UrlDecode, base64UrlEncode, importLockboxKey, isLockboxToken, lockboxHash, parseLockboxHash } from './link.ts'
import { toHex } from './seal.ts'

const VECTORS = JSON.parse(readFileSync(new URL('../../../../design/core/lockbox-vectors.json', import.meta.url), 'utf8')) as {
  link_example: string
  recipient_public_hex: string
  recipient_public_b64url: string
}
const [TOKEN, KEY] = VECTORS.link_example.slice(1).split('.')

test('the vectors link parses to its token and recipient key', async () => {
  const link = parseLockboxHash(VECTORS.link_example)
  assert.ok(link)
  assert.equal(link.token, TOKEN)
  assert.equal(toHex(link.recipientKey), VECTORS.recipient_public_hex)
  assert.ok(await importLockboxKey(link))
  assert.equal(lockboxHash(link), VECTORS.link_example)
  assert.deepEqual(parseLockboxHash(VECTORS.link_example.slice(1)), link)
})

test('the link keeps everything in the fragment', () => {
  const url = new URL(`/lockbox${VECTORS.link_example}`, 'https://vault.example')
  assert.equal(url.pathname, '/lockbox')
  assert.equal(url.search, '')
  assert.equal(url.hash, VECTORS.link_example)
})

test('token shape is vhl_<uuid>_<52 lowercase Crockford base32>', () => {
  assert.ok(isLockboxToken(TOKEN))
  const secret = TOKEN.split('_')[2]
  assert.equal(secret.length, 52)
  assert.ok(!isLockboxToken(TOKEN.replace('vhl_', 'vhs_')))
  assert.ok(!isLockboxToken(TOKEN.slice(0, -1)))
  assert.ok(!isLockboxToken(TOKEN + 'a'))
  assert.ok(!isLockboxToken(TOKEN.slice(0, -1) + 'u')) // not Crockford
  assert.ok(!isLockboxToken(TOKEN.slice(0, -1) + 'A'))
  assert.ok(!isLockboxToken(TOKEN.replace(/_[0-9a-f]{8}-/, '_0000000-')))
  assert.ok(!isLockboxToken(`${TOKEN}_x`))
})

test('parseLockboxHash refuses malformed fragments', () => {
  const bad = [
    '',
    '#',
    `#${TOKEN}`,
    `#${TOKEN}.`,
    `#.${KEY}`,
    `#${TOKEN}.${KEY}.x`,
    `#${TOKEN}.${KEY}=`, // padded
    `#${TOKEN}.${KEY.slice(0, -1)}`, // 64 bytes
    `#${TOKEN}.${KEY}AA`, // too long
    `#${TOKEN}.${KEY.replace(/[-_]/, '+')}`, // standard base64
    `#${TOKEN}.${KEY.slice(0, -1)}${KEY.at(-1) === 'B' ? 'C' : 'B'}`, // non-canonical last character
    `#${TOKEN}%2E${KEY}`,
    `#${TOKEN.toUpperCase()}.${KEY}`,
  ]
  for (const hash of bad) assert.equal(parseLockboxHash(hash), null, hash)
})

test('a key must start with 0x04 and be a point on P-256', async () => {
  const raw = base64UrlDecode(KEY)!
  const compressed = new Uint8Array(raw)
  compressed[0] = 0x03
  assert.equal(parseLockboxHash(`#${TOKEN}.${base64UrlEncode(compressed)}`), null)
  const offCurve = new Uint8Array(raw)
  offCurve[64] ^= 1
  const link = parseLockboxHash(`#${TOKEN}.${base64UrlEncode(offCurve)}`)
  assert.ok(link) // shape is fine
  assert.equal(await importLockboxKey(link), null)
})

test('base64url is canonical, unpadded and round-trips', () => {
  for (let n = 0; n < 70; n++) {
    const bytes = new Uint8Array(n).map((_, i) => (i * 37 + n) & 0xff)
    const text = base64UrlEncode(bytes)
    assert.equal(text, Buffer.from(bytes).toString('base64url'))
    assert.deepEqual(base64UrlDecode(text), bytes)
  }
  assert.equal(base64UrlDecode('A'), null)
  assert.equal(base64UrlDecode('AB'), null) // low bits set
  assert.deepEqual(base64UrlDecode('AA'), new Uint8Array([0]))
  assert.equal(base64UrlDecode('AA=='), null)
  assert.equal(VECTORS.recipient_public_b64url, KEY)
})
