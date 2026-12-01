#!/usr/bin/env node
// Writes design/core/lockbox-vectors.json, the LBX1 test vectors shared by the web, core and Desktop tests
// (design/core/lockbox.md, "Envelope LBX1"). `--check` regenerates them and fails when the committed file differs.
//
// Deliberately independent of web/src/features/lockbox/seal.ts: this is a second, plain WebCrypto implementation, so
// the web unit test that compares seal.ts against the file proves two implementations agree. Every key is derived from
// a fixed label, so the output is byte-for-byte reproducible.
//
//   node tools/dev/lockbox_vectors.mjs           # write
//   node tools/dev/lockbox_vectors.mjs --check   # verify

import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const OUT = resolve(dirname(fileURLToPath(import.meta.url)), '../../design/core/lockbox-vectors.json')
const { subtle } = globalThis.crypto
const enc = new TextEncoder()
const ECDH = { name: 'ECDH', namedCurve: 'P-256' }
const BUCKETS = [1024, 4096, 16384, 65536]
const INFO = 'vh/lockbox/seal/v1'

const hex = bytes => Buffer.from(bytes).toString('hex')
const unhex = text => new Uint8Array(Buffer.from(text, 'hex'))
const b64url = bytes => Buffer.from(bytes).toString('base64url')
const cat = (...parts) => new Uint8Array(Buffer.concat(parts.map(p => Buffer.from(p))))
const sha256 = async bytes => new Uint8Array(await subtle.digest('SHA-256', bytes))

// RFC 5915 ECPrivateKey in PKCS#8 without the optional public key; the importer computes the point.
const pkcs8 = scalar => cat(unhex('3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420'), scalar)

const keyFromLabel = async label => {
  const scalar = await sha256(enc.encode(`vh/lockbox/vectors/v1/${label}`))
  const priv = await subtle.importKey('pkcs8', pkcs8(scalar), ECDH, true, ['deriveBits'])
  const jwk = await subtle.exportKey('jwk', priv)
  const pub = cat([4], Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url'))
  return { scalar, priv, pub, pkcs8: new Uint8Array(await subtle.exportKey('pkcs8', priv)) }
}

const uuidBytes = id => unhex(id.replace(/-/g, ''))

const lbx1 = async ({ recipient, ephemeral, lockboxId, template, payload }) => {
  const recipientKey = await subtle.importKey('raw', recipient.pub, ECDH, false, [])
  const z = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, ephemeral.priv, 256))
  const salt = await sha256(cat(ephemeral.pub, recipient.pub))
  const ikm = await subtle.importKey('raw', z, 'HKDF', false, ['deriveBits'])
  const aesKey = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(INFO) }, ikm, 256))
  const templateSha = await sha256(enc.encode(template))
  const header = cat(enc.encode('LBX1'), [1, 1, 0, 0], uuidBytes(lockboxId), templateSha, ephemeral.pub)
  const body = enc.encode(payload)
  const bucket = BUCKETS.find(n => 4 + body.length <= n)
  const plaintext = new Uint8Array(bucket)
  new DataView(plaintext.buffer).setUint32(0, body.length)
  plaintext.set(body, 4)
  const key = await subtle.importKey('raw', aesKey, 'AES-GCM', false, ['encrypt'])
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12), additionalData: header, tagLength: 128 }, key, plaintext))
  return { z, salt, aesKey, templateSha, header, bucket, length: body.length, envelope: cat(header, ct) }
}

const template = ({ title, from, message, fields, allowExtra, allowNote }) =>
  JSON.stringify({ v: 1, title, from, message, fields, allow_extra: allowExtra, allow_note: allowNote })

const CASES = [
  {
    name: 'small_unicode',
    lockbox_id: '0f8e2c7a-5d4b-4e1a-9c3f-2b6d8a1e7c40',
    template: template({
      title: 'Zugangsdaten für den Server ✓',
      from: 'Valkyrian Labs (Cooper)',
      message: 'Please send the admin login for the staging box.\nThanks!',
      fields: [
        { id: 'username', label: 'Username', kind: 'username', required: true },
        { id: 'password', label: 'Password', kind: 'password', hint: 'Case sensitive', required: true },
      ],
      allowExtra: false,
      allowNote: true,
    }),
    payload: JSON.stringify({ v: 1, fields: { username: 'admin', password: 'correct horse battery staple ✓' }, note: 'Läuft bis Freitag.' }),
  },
  {
    // 1020 bytes of JSON: 4 + 1020 fills the 1024 bucket exactly, with no padding.
    name: 'exact_1024',
    lockbox_id: '6a1d3f20-9b7e-4c55-8e02-d4c1b0a9f3e7',
    template: template({
      title: 'API key',
      from: '',
      message: '',
      fields: [{ id: 'key', label: 'API key', kind: 'secret', required: true }],
      allowExtra: false,
      allowNote: false,
    }),
    payload: null, // filled below to exactly 1020 bytes
  },
  {
    name: 'medium_4096',
    lockbox_id: 'c3b9a8e1-2f47-4d6a-b5c0-71e9d2f8a4b6',
    template: template({
      title: 'Cloud account',
      from: 'Ops',
      message: 'Root account and recovery codes.',
      fields: [
        { id: 'url', label: 'Console URL', kind: 'url', required: false },
        { id: 'email', label: 'Account email', kind: 'text', required: true },
        { id: 'codes', label: 'Recovery codes', kind: 'note', hint: 'One per line', required: false },
      ],
      allowExtra: true,
      allowNote: false,
    }),
    payload: JSON.stringify({
      v: 1,
      fields: {
        url: 'https://console.example.com/',
        email: 'root@example.com',
        codes: Array.from({ length: 40 }, (_, i) => `code-${String(i).padStart(2, '0')}-${'x'.repeat(24)}`).join('\n'),
      },
      extra: [{ label: 'MFA serial', value: 'GAKT000123456' }],
    }),
  },
]

{
  const base = { v: 1, fields: { key: '' } }
  const overhead = enc.encode(JSON.stringify(base)).length
  base.fields.key = 'k'.repeat(1020 - overhead)
  CASES[1].payload = JSON.stringify(base)
}

const build = async () => {
  const recipient = await keyFromLabel('recipient')
  const vectors = []
  for (const [index, c] of CASES.entries()) {
    const ephemeral = await keyFromLabel(`ephemeral-${index}`)
    const r = await lbx1({ recipient, ephemeral, lockboxId: c.lockbox_id, template: c.template, payload: c.payload })
    vectors.push({
      name: c.name,
      lockbox_id: c.lockbox_id,
      template: c.template,
      template_sha256_hex: hex(r.templateSha),
      payload_json: c.payload,
      payload_length: r.length,
      bucket: r.bucket,
      ephemeral_private_scalar_hex: hex(ephemeral.scalar),
      ephemeral_private_pkcs8_hex: hex(ephemeral.pkcs8),
      ephemeral_public_hex: hex(ephemeral.pub),
      shared_secret_hex: hex(r.z),
      hkdf_salt_hex: hex(r.salt),
      aes_key_hex: hex(r.aesKey),
      header_hex: hex(r.header),
      envelope_hex: hex(r.envelope),
      envelope_length: r.envelope.length,
    })
  }

  const first = vectors[0]
  const env = unhex(first.envelope_hex)
  const flip = (bytes, at, mask) => {
    const out = new Uint8Array(bytes)
    out[at] ^= mask
    return out
  }
  const negative = [
    {
      name: 'wrong_template_hash',
      note: 'The opener holds a template that differs from the one sealed (one character of the title). Refuse before decrypting.',
      base: first.name,
      lockbox_id: first.lockbox_id,
      template: first.template.replace('Zugangsdaten', 'Zugangsdatem'),
      envelope_hex: first.envelope_hex,
      expect: 'template_mismatch',
    },
    {
      name: 'wrong_lockbox_id',
      note: 'The opener expects another lockbox. Refuse before decrypting.',
      base: first.name,
      lockbox_id: vectors[1].lockbox_id,
      template: first.template,
      envelope_hex: first.envelope_hex,
      expect: 'lockbox_mismatch',
    },
    {
      name: 'flipped_tag_bit',
      note: 'Lowest bit of the last tag byte flipped. Structure is valid; AES-GCM authentication fails.',
      base: first.name,
      lockbox_id: first.lockbox_id,
      template: first.template,
      envelope_hex: hex(flip(env, env.length - 1, 0x01)),
      expect: 'decrypt_failed',
    },
    {
      name: 'flipped_header_ephemeral_bit',
      note: 'One bit of the ephemeral key x coordinate flipped (byte 60). Either the point does not import or the AAD and key change; never opens.',
      base: first.name,
      lockbox_id: first.lockbox_id,
      template: first.template,
      envelope_hex: hex(flip(env, 60, 0x01)),
      expect: 'decrypt_failed',
    },
    {
      name: 'reserved_nonzero',
      note: 'Reserved byte 7 set. Structural refusal (node and opener).',
      base: first.name,
      lockbox_id: first.lockbox_id,
      template: first.template,
      envelope_hex: hex(flip(env, 7, 0x01)),
      expect: 'structure',
    },
    {
      name: 'not_a_bucket_length',
      note: 'Last byte removed: n + 16 is no longer a bucket size plus the tag. Structural refusal (node and opener).',
      base: first.name,
      lockbox_id: first.lockbox_id,
      template: first.template,
      envelope_hex: hex(env.subarray(0, env.length - 1)),
      expect: 'structure',
    },
  ]

  const tokenSecret = Array.from(await sha256(enc.encode('vh/lockbox/vectors/v1/token')), b => '0123456789abcdefghjkmnpqrstvwxyz'[b & 31]).join('')
  const token = `vhl_7d3c1b2a-4e5f-4a6b-8c7d-9e0f1a2b3c4d_${tokenSecret}${tokenSecret.slice(0, 20)}`

  return {
    description:
      'Lockbox envelope LBX1 test vectors (design/core/lockbox.md). Generated by tools/dev/lockbox_vectors.mjs; do not edit by hand. ' +
      'All keys are P-256. Hex is lowercase. Public keys are 65-byte uncompressed SEC1. Private keys are given as the raw 32-byte scalar and as PKCS#8 DER. ' +
      'Each vector: template is the exact stored string (hash its UTF-8 bytes); payload_json is the exact plaintext JSON; ' +
      'shared_secret = ECDH x coordinate; hkdf_salt = SHA-256(ephemeral_public || recipient_public); aes_key = HKDF-SHA-256(shared_secret, hkdf_salt, info, 32); ' +
      'header = envelope bytes 0..120 (the AAD); nonce = 12 zero bytes; plaintext = u32 big-endian payload_length || payload || zeros to bucket. ' +
      'Sealing with the given ephemeral key must reproduce envelope_hex exactly; opening with the recipient key must return payload_json. ' +
      "negative[]: open with the recipient key, the given lockbox_id and template; each must be refused with the reason in expect " +
      "('structure' = header or length invalid, 'lockbox_mismatch', 'template_mismatch', 'decrypt_failed'). " +
      'link_example is a well-formed link fragment for the recipient key (token shape vhl_<uuid>_<52 lowercase Crockford base32>).',
    format: 'LBX1',
    version: 1,
    suite: 1,
    hkdf_info: INFO,
    buckets: BUCKETS,
    header_length: 121,
    tag_length: 16,
    recipient_private_scalar_hex: hex(recipient.scalar),
    recipient_private_pkcs8_hex: hex(recipient.pkcs8),
    recipient_public_hex: hex(recipient.pub),
    recipient_public_b64url: b64url(recipient.pub),
    recipient_public_sha256_hex: hex(await sha256(recipient.pub)),
    link_example: `#${token}.${b64url(recipient.pub)}`,
    vectors,
    negative,
  }
}

const text = JSON.stringify(await build(), null, 2) + '\n'
if (process.argv.includes('--check')) {
  let current = ''
  try {
    current = readFileSync(OUT, 'utf8')
  } catch {
    console.error(`lockbox vectors: ${OUT} is missing; run without --check to write it`)
    process.exit(1)
  }
  if (current !== text) {
    console.error('lockbox vectors: design/core/lockbox-vectors.json differs from what tools/dev/lockbox_vectors.mjs generates')
    process.exit(1)
  }
  console.log('lockbox vectors: up to date')
} else {
  writeFileSync(OUT, text)
  console.log(`lockbox vectors: wrote ${OUT}`)
}
