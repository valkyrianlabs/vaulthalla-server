// Lockbox envelope LBX1 (design/core/lockbox.md, "Envelope LBX1"): what the client's browser seals to the opener's
// public key. WebCrypto only (`crypto.subtle`: ECDH P-256, HKDF-SHA-256, AES-256-GCM); no crypto dependency. Pure and
// runtime-neutral (browser and Node 24), so the same code seals in the page, opens in tests and, later, in the console
// opener. Vectors: design/core/lockbox-vectors.json (tools/dev/lockbox_vectors.mjs), shared with core and Desktop.
//
// Layout, all integers big-endian:
//   0   4   magic "LBX1"
//   4   1   version = 1
//   5   1   suite = 1 (ECDH P-256, HKDF-SHA-256, AES-256-GCM)
//   6   2   reserved = 0
//   8   16  lockbox id (UUID bytes)
//   24  32  SHA-256 of the template's UTF-8 bytes, exactly as stored
//   56  65  ephemeral public key, uncompressed SEC1
//   121 n+16 AES-256-GCM ciphertext and tag; AAD = bytes 0..120, nonce = 12 zero bytes (the key is used once)
// key = HKDF-SHA-256(ikm = ECDH x coordinate, salt = SHA-256(ephemeral pub ‖ recipient pub), info "vh/lockbox/seal/v1")
// plaintext = 4-byte length L ‖ L bytes of UTF-8 JSON ‖ zero padding, n ∈ BUCKETS (the smallest that fits).

export const MAGIC = new Uint8Array([0x4c, 0x42, 0x58, 0x31]) // "LBX1"
export const VERSION = 1
export const SUITE = 1
export const HEADER_LENGTH = 121
export const TAG_LENGTH = 16
export const PUBLIC_KEY_LENGTH = 65
export const BUCKETS = [1024, 4096, 16384, 65536] as const
export const MAX_PAYLOAD_BYTES = BUCKETS[BUCKETS.length - 1] - 4
export const HKDF_INFO = 'vh/lockbox/seal/v1'

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const
const encoder = new TextEncoder()

type Bytes = Uint8Array<ArrayBuffer>

// A private copy with its own ArrayBuffer (what WebCrypto's BufferSource accepts), whatever the caller passed.
const own = (bytes: Uint8Array): Bytes => new Uint8Array(bytes)

const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

export const equalBytes = (a: Uint8Array, b: Uint8Array) => {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

export const toHex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')

export const fromHex = (hex: string): Bytes => {
  if (hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw new Error('Invalid hex')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

// Standard base64 with padding, as `lockbox.public.submit` takes the envelope.
export const toBase64 = (bytes: Uint8Array) => {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(bin)
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export const uuidToBytes = (id: string): Bytes => {
  if (!UUID.test(id)) throw new Error('Invalid lockbox id')
  return fromHex(id.replace(/-/g, ''))
}

export const bytesToUuid = (bytes: Uint8Array) => {
  const h = toHex(bytes)
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`
}

export const sha256 = async (bytes: Uint8Array): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest('SHA-256', own(bytes)))

// The template hash is over the exact string the node stored and served: UTF-8 of the JS string, never re-serialized.
export const templateHash = (template: string) => sha256(encoder.encode(template))

export const bucketFor = (payloadBytes: number) => {
  const bucket = BUCKETS.find(n => 4 + payloadBytes <= n)
  if (bucket === undefined) throw new RangeError('The answer is too large to seal')
  return bucket
}

// 4-byte big-endian length ‖ payload ‖ zeros, sized to the smallest bucket that fits.
export const padPlaintext = (payload: Uint8Array): Bytes => {
  const out = new Uint8Array(bucketFor(payload.length))
  new DataView(out.buffer).setUint32(0, payload.length)
  out.set(payload, 4)
  return out
}

// The inverse, strict: a bucket size, a length that fits, and zero padding only.
export const unpadPlaintext = (plaintext: Uint8Array): Bytes => {
  if (!(BUCKETS as readonly number[]).includes(plaintext.length)) throw new Error('Plaintext is not a bucket size')
  const length = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0)
  if (length > plaintext.length - 4) throw new Error('Plaintext length out of range')
  for (let i = 4 + length; i < plaintext.length; i++) if (plaintext[i] !== 0) throw new Error('Plaintext padding is not zero')
  return own(plaintext.subarray(4, 4 + length))
}

// The recipient key from the link: 65 bytes, uncompressed (0x04), and a point on P-256 (importKey checks it).
export const importRecipientKey = async (raw: Uint8Array): Promise<CryptoKey> => {
  if (raw.length !== PUBLIC_KEY_LENGTH || raw[0] !== 0x04) throw new Error('Invalid recipient key')
  return crypto.subtle.importKey('raw', own(raw), ECDH, true, [])
}

export interface EphemeralKey {
  privateKey: CryptoKey
  publicKey: Uint8Array // 65 bytes, uncompressed
}

export const generateEphemeral = async (): Promise<EphemeralKey> => {
  const pair = (await crypto.subtle.generateKey(ECDH, false, ['deriveBits'])) as CryptoKeyPair
  return { privateKey: pair.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)) }
}

// PKCS#8 (RFC 5915 ECPrivateKey, P-256, public key omitted) around a raw 32-byte scalar. WebCrypto cannot import a
// bare scalar for ECDH; the vectors and tests use this to pin keys, and the importer recomputes the public point.
const PKCS8_P256_PREFIX = fromHex('3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420')

export const pkcs8FromScalar = (scalar: Uint8Array): Bytes => {
  if (scalar.length !== 32) throw new Error('A P-256 scalar is 32 bytes')
  return concat(PKCS8_P256_PREFIX, scalar)
}

export const importPrivateKey = (pkcs8: Uint8Array, extractable = false) =>
  crypto.subtle.importKey('pkcs8', own(pkcs8), ECDH, extractable, ['deriveBits'])

const b64urlDecode = (text: string): Bytes => {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))
  return Uint8Array.from(bin, c => c.charCodeAt(0))
}

// The 65-byte public key of a private key (exported as JWK, which every WebCrypto has for EC keys).
export const publicKeyOf = async (privateKey: CryptoKey): Promise<Bytes> => {
  const jwk = await crypto.subtle.exportKey('jwk', privateKey)
  if (!jwk.x || !jwk.y) throw new Error('Not an EC private key')
  return concat(new Uint8Array([0x04]), b64urlDecode(jwk.x), b64urlDecode(jwk.y))
}

export const ephemeralFromPkcs8 = async (pkcs8: Uint8Array): Promise<EphemeralKey> => {
  const exportable = await importPrivateKey(pkcs8, true)
  return { privateKey: await importPrivateKey(pkcs8, false), publicKey: await publicKeyOf(exportable) }
}

const deriveKey = async (privateKey: CryptoKey, peer: CryptoKey, ephemeralPub: Uint8Array, recipientPub: Uint8Array, usage: KeyUsage) => {
  const z = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256))
  try {
    const ikm = await crypto.subtle.importKey('raw', z, 'HKDF', false, ['deriveKey'])
    const salt = await sha256(concat(ephemeralPub, recipientPub))
    return await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode(HKDF_INFO) },
      ikm,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage],
    )
  } finally {
    z.fill(0)
  }
}

const NONCE = new Uint8Array(12)

export interface SealInput {
  recipientKey: Uint8Array // 65 bytes, from the link
  lockboxId: string | Uint8Array // UUID string or its 16 bytes
  template: string // exactly as the node served it
  payload: string | Uint8Array // the payload JSON (buildPayloadJson) or its UTF-8 bytes
  ephemeral?: EphemeralKey // tests and vectors only; a fresh key per seal otherwise
}

export const buildHeader = (lockboxId: Uint8Array, templateSha256: Uint8Array, ephemeralPub: Uint8Array): Bytes => {
  if (lockboxId.length !== 16 || templateSha256.length !== 32 || ephemeralPub.length !== PUBLIC_KEY_LENGTH)
    throw new Error('Invalid envelope header part')
  return concat(MAGIC, new Uint8Array([VERSION, SUITE, 0, 0]), lockboxId, templateSha256, ephemeralPub)
}

export const seal = async ({ recipientKey, lockboxId, template, payload, ephemeral }: SealInput): Promise<Bytes> => {
  const recipient = await importRecipientKey(recipientKey)
  const eph = ephemeral ?? (await generateEphemeral())
  const id = typeof lockboxId === 'string' ? uuidToBytes(lockboxId) : own(lockboxId)
  const header = buildHeader(id, await templateHash(template), eph.publicKey)
  const body = typeof payload === 'string' ? encoder.encode(payload) : own(payload)
  const plaintext = padPlaintext(body)
  try {
    const key = await deriveKey(eph.privateKey, recipient, eph.publicKey, recipientKey, 'encrypt')
    const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: NONCE, additionalData: header, tagLength: 128 }, key, plaintext)
    return concat(header, new Uint8Array(sealed))
  } finally {
    plaintext.fill(0)
    if (typeof payload === 'string') body.fill(0)
  }
}

export interface EnvelopeHeader {
  lockboxId: string
  templateSha256: Bytes
  ephemeralPublicKey: Bytes
  bucket: number
}

// Structure only, as the node checks it: length, magic, version, suite, reserved, and a bucket-sized body.
export const parseEnvelope = (envelope: Uint8Array): EnvelopeHeader => {
  const bucket = envelope.length - HEADER_LENGTH - TAG_LENGTH
  if (!(BUCKETS as readonly number[]).includes(bucket)) throw new Error('Envelope length is not a bucket size')
  if (!equalBytes(envelope.subarray(0, 4), MAGIC)) throw new Error('Not an LBX1 envelope')
  if (envelope[4] !== VERSION) throw new Error('Unsupported envelope version')
  if (envelope[5] !== SUITE) throw new Error('Unsupported envelope suite')
  if (envelope[6] !== 0 || envelope[7] !== 0) throw new Error('Envelope reserved bytes are not zero')
  if (envelope[56] !== 0x04) throw new Error('Envelope ephemeral key is not uncompressed')
  return {
    lockboxId: bytesToUuid(envelope.subarray(8, 24)),
    templateSha256: own(envelope.subarray(24, 56)),
    ephemeralPublicKey: own(envelope.subarray(56, HEADER_LENGTH)),
    bucket,
  }
}

export interface OpenInput {
  envelope: Uint8Array
  privateKey: CryptoKey // the opener's ECDH key
  recipientKey: Uint8Array // its 65-byte public key (part of the HKDF salt)
  lockboxId: string // what the opener created
  template: string // the template the opener created: a different hash means the node changed the question
}

// The opener's side. Returns the payload JSON text; refuses a different lockbox or template before decrypting.
export const open = async ({ envelope, privateKey, recipientKey, lockboxId, template }: OpenInput): Promise<string> => {
  const header = parseEnvelope(envelope)
  if (header.lockboxId !== lockboxId.toLowerCase()) throw new Error('The envelope belongs to another lockbox')
  if (!equalBytes(header.templateSha256, await templateHash(template))) throw new Error('The envelope was sealed for a different template')
  // An ephemeral key off the curve can only come from tampering: it fails like a bad tag.
  const ephemeral = await importRecipientKey(header.ephemeralPublicKey).catch(() => {
    throw new Error('The envelope does not open with this key')
  })
  const key = await deriveKey(privateKey, ephemeral, header.ephemeralPublicKey, recipientKey, 'decrypt')
  let plaintext: Bytes
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: NONCE, additionalData: own(envelope.subarray(0, HEADER_LENGTH)), tagLength: 128 },
        key,
        own(envelope.subarray(HEADER_LENGTH)),
      ),
    )
  } catch {
    throw new Error('The envelope does not open with this key')
  }
  try {
    const body = unpadPlaintext(plaintext)
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(body)
    } finally {
      body.fill(0)
    }
  } finally {
    plaintext.fill(0)
  }
}
