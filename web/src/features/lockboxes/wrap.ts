// The console opener's wrapped key (design/core/lockbox.md, "Openers"): the browser makes the lockbox's P-256 key pair,
// exports the private key as PKCS#8 and encrypts it with AES-256-GCM under a key from the owner's passkey (WebAuthn PRF)
// or a passphrase (PBKDF2-SHA-256). The node stores the result as `opener_wrap`, an opaque JSON string it never reads.
// WebCrypto only and pure (browser and Node 24): see wrap.test.ts. The private key never leaves this module unwrapped
// except as a non-extractable CryptoKey, and the PKCS#8 bytes are zeroed as soon as they are used.
//
// Besides the wrapped key the wrap carries two hashes, and the AAD is key_sha256 (32) ‖ template_sha256 (32):
//   key_sha256       SHA-256 of the 65-byte recipient key. The key itself is never in the wrap: the node must not
//                    learn the key a lockbox is sealed to (it could seal a forged answer to it), so the opener derives
//                    the public key from the unwrapped private key and checks it against this hash and the lockbox's
//                    opener_key_sha256.
//   template_sha256  SHA-256 of the exact template created with the key. A console opener keeps nothing between create
//                    and open, so without this the "the node changed the question" check (security property 3) would
//                    compare the envelope with the template the same node serves.
// Binary values are unpadded base64url.

import {
  importPrivateKey,
  publicKeyOf,
  sha256,
  templateHash,
  toHex,
  equalBytes,
  PUBLIC_KEY_LENGTH,
} from '../lockbox/seal.ts'
import { base64UrlDecode, base64UrlEncode } from '../lockbox/link.ts'

export const WRAP_INFO = 'vh/lockbox/wrap/v1'
export const PBKDF2_ITERATIONS = 600_000
// A wrap from anywhere else may not ask for more work than this (a node could otherwise stall the tab).
export const MAX_PBKDF2_ITERATIONS = 10_000_000
export const MIN_PASSPHRASE_LENGTH = 12
export const SALT_LENGTH = 32
export const IV_LENGTH = 12
export const MAX_WRAP_BYTES = 4096

type Bytes = Uint8Array<ArrayBuffer>

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const
const encoder = new TextEncoder()
const own = (bytes: Uint8Array): Bytes => new Uint8Array(bytes)

export type WrapErrorCode = 'unreadable' | 'wrong_secret' | 'wrong_key' | 'tampered'

export class WrapError extends Error {
  readonly code: WrapErrorCode
  constructor(code: WrapErrorCode, message: string) {
    super(message)
    this.name = 'WrapError'
    this.code = code
  }
}

interface WrapCommon {
  v: 1
  iv: string
  wrapped: string
  key_sha256: string
  template_sha256: string
}

export interface PasskeyWrap extends WrapCommon {
  kind: 'passkey-prf'
  credential_id: string
  salt: string
}

export interface PassphraseWrap extends WrapCommon {
  kind: 'passphrase'
  kdf: 'pbkdf2-sha256'
  iterations: number
  salt: string
}

export type Wrap = PasskeyWrap | PassphraseWrap

// What unlocks a wrap: the passphrase, or the passkey's PRF output for the wrap's salt.
export type WrapSecret = { kind: 'passphrase'; passphrase: string } | { kind: 'passkey-prf'; prfOutput: Uint8Array }

// What a new wrap is made with. For a passkey, the PRF output came from a ceremony that evaluated `salt`.
export type WrapMethod =
  | { kind: 'passphrase'; passphrase: string }
  | { kind: 'passkey-prf'; credentialId: string; salt: Uint8Array; prfOutput: Uint8Array }

export const randomBytes = (length: number): Bytes => crypto.getRandomValues(new Uint8Array(length))

// Passphrases are compared as typed, after Unicode NFC (the same words typed on another keyboard give the same bytes).
const passphraseBytes = (passphrase: string): Bytes => encoder.encode(passphrase.normalize('NFC'))

export const passphraseProblem = (passphrase: string): string | null =>
  [...passphrase.normalize('NFC')].length < MIN_PASSPHRASE_LENGTH ?
    `Use at least ${MIN_PASSPHRASE_LENGTH} characters.`
  : null

// 25 random characters (125 bits) from Crockford's lowercase base32 alphabet, in groups of five: easy to read aloud,
// no look-alikes (no i, l, o, u). 32 symbols divide 256, so masking a byte stays uniform.
const PASSPHRASE_ALPHABET = '0123456789abcdefghjkmnpqrstvwxyz'
export const generatePassphrase = (): string => {
  const bytes = randomBytes(25)
  const chars = Array.from(bytes, b => PASSPHRASE_ALPHABET[b & 31])
  bytes.fill(0)
  return [0, 5, 10, 15, 20].map(at => chars.slice(at, at + 5).join('')).join('-')
}

const deriveFromPassphrase = async (passphrase: string, salt: Uint8Array, iterations: number, usage: KeyUsage) => {
  const bytes = passphraseBytes(passphrase)
  try {
    const base = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey'])
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: own(salt), iterations },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage],
    )
  } finally {
    bytes.fill(0)
  }
}

// HKDF-SHA-256 over the PRF output (no HKDF salt: the PRF was already evaluated at the wrap's random salt).
const deriveFromPrf = async (prfOutput: Uint8Array, usage: KeyUsage) => {
  if (prfOutput.length < 32) throw new WrapError('wrong_secret', 'The passkey gave no usable key')
  const ikm = await crypto.subtle.importKey('raw', own(prfOutput), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: encoder.encode(WRAP_INFO) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  )
}

const aadOf = (keySha256: Uint8Array, templateSha256: Uint8Array): Bytes => {
  const out = new Uint8Array(keySha256.length + templateSha256.length)
  out.set(keySha256, 0)
  out.set(templateSha256, keySha256.length)
  return out
}

export interface NewOpener {
  publicKey: Bytes // 65 bytes, uncompressed: goes into the link only
  keySha256: string // 64 hex digits: opener.key_sha256
  wrap: string // opener.wrap
}

// Makes the lockbox's key pair and wraps its private key. `template` is the exact string lockbox.create will send.
export const createOpener = async (template: string, method: WrapMethod): Promise<NewOpener> => {
  const pair = (await crypto.subtle.generateKey(ECDH, true, ['deriveBits'])) as CryptoKeyPair
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  const tHash = await templateHash(template)
  const kHash = await sha256(publicKey)
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  try {
    const iv = randomBytes(IV_LENGTH)
    const salt = method.kind === 'passphrase' ? randomBytes(SALT_LENGTH) : own(method.salt)
    if (salt.length !== SALT_LENGTH) throw new Error('The passkey salt must be 32 bytes')
    const key =
      method.kind === 'passphrase' ?
        await deriveFromPassphrase(method.passphrase, salt, PBKDF2_ITERATIONS, 'encrypt')
      : await deriveFromPrf(method.prfOutput, 'encrypt')
    const wrapped = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aadOf(kHash, tHash), tagLength: 128 },
        key,
        pkcs8,
      ),
    )
    const common = {
      iv: base64UrlEncode(iv),
      wrapped: base64UrlEncode(wrapped),
      key_sha256: base64UrlEncode(kHash),
      template_sha256: base64UrlEncode(tHash),
    }
    const wrap: Wrap =
      method.kind === 'passphrase' ?
        {
          v: 1,
          kind: 'passphrase',
          kdf: 'pbkdf2-sha256',
          iterations: PBKDF2_ITERATIONS,
          salt: base64UrlEncode(salt),
          ...common,
        }
      : { v: 1, kind: 'passkey-prf', credential_id: method.credentialId, salt: base64UrlEncode(salt), ...common }
    return { publicKey, keySha256: toHex(kHash), wrap: JSON.stringify(wrap) }
  } finally {
    pkcs8.fill(0)
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const KEYS = {
  'passkey-prf': ['v', 'kind', 'credential_id', 'salt', 'iv', 'wrapped', 'key_sha256', 'template_sha256'],
  passphrase: ['v', 'kind', 'kdf', 'iterations', 'salt', 'iv', 'wrapped', 'key_sha256', 'template_sha256'],
} as const

const binary = (value: unknown, what: string, min: number, max = min): Bytes => {
  const bytes = typeof value === 'string' ? base64UrlDecode(value) : null
  if (!bytes || bytes.length < min || bytes.length > max)
    throw new WrapError('unreadable', `The wrapped key's ${what} is not readable`)
  return own(bytes)
}

// Structure only; nothing here proves the wrap is genuine (the AES-GCM tag does).
export const parseWrap = (text: string): Wrap => {
  if (typeof text !== 'string' || !text || encoder.encode(text).length > MAX_WRAP_BYTES)
    throw new WrapError('unreadable', 'The wrapped key is missing')
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new WrapError('unreadable', 'The wrapped key is not readable')
  }
  if (!isObject(parsed) || parsed.v !== 1)
    throw new WrapError('unreadable', 'The wrapped key uses a version this console does not know')
  const kind = parsed.kind
  if (kind !== 'passkey-prf' && kind !== 'passphrase')
    throw new WrapError('unreadable', 'The wrapped key is of an unknown kind')
  const allowed: readonly string[] = KEYS[kind]
  for (const key of Object.keys(parsed))
    if (!allowed.includes(key)) throw new WrapError('unreadable', `The wrapped key has an unknown part (${key})`)
  binary(parsed.iv, 'IV', IV_LENGTH)
  binary(parsed.salt, 'salt', 16, 64)
  binary(parsed.wrapped, 'ciphertext', 17, 1024)
  binary(parsed.key_sha256, 'key hash', 32)
  binary(parsed.template_sha256, 'template hash', 32)
  if (kind === 'passkey-prf') {
    binary(parsed.credential_id, 'passkey id', 1, 1023)
    return parsed as unknown as PasskeyWrap
  }
  if (parsed.kdf !== 'pbkdf2-sha256')
    throw new WrapError('unreadable', 'The wrapped key uses an unknown key derivation')
  const iterations = parsed.iterations
  if (
    typeof iterations !== 'number'
    || !Number.isInteger(iterations)
    || iterations < PBKDF2_ITERATIONS
    || iterations > MAX_PBKDF2_ITERATIONS
  )
    throw new WrapError('unreadable', 'The wrapped key asks for an unexpected amount of work')
  return parsed as unknown as PassphraseWrap
}

export interface UnwrappedOpener {
  privateKey: CryptoKey // non-extractable ECDH key
  recipientKey: Bytes // its 65-byte public key
  templateSha256: Bytes // the template the key was created for (authenticated)
}

// `keySha256` is the lockbox's opener_key_sha256 (hex). Throws WrapError: wrong_key when the wrap is for another key,
// wrong_secret when the passphrase or passkey does not open it (or the wrap was altered: GCM cannot tell them apart),
// tampered when what it opened is not the key it claims.
export const unwrapOpener = async (text: string, secret: WrapSecret, keySha256: string): Promise<UnwrappedOpener> => {
  const wrap = parseWrap(text)
  if (wrap.kind !== secret.kind) throw new WrapError('wrong_secret', 'This lockbox is unlocked another way')
  const keyHash = binary(wrap.key_sha256, 'key hash', 32)
  if (toHex(keyHash) !== keySha256.toLowerCase())
    throw new WrapError('wrong_key', 'The wrapped key belongs to another lockbox')
  const templateSha256 = binary(wrap.template_sha256, 'template hash', 32)
  const salt = binary(wrap.salt, 'salt', 16, 64)
  const key =
    secret.kind === 'passphrase' && wrap.kind === 'passphrase' ?
      await deriveFromPassphrase(secret.passphrase, salt, wrap.iterations, 'decrypt')
    : await deriveFromPrf((secret as { prfOutput: Uint8Array }).prfOutput, 'decrypt')
  let pkcs8: Bytes
  try {
    pkcs8 = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: binary(wrap.iv, 'IV', IV_LENGTH),
          additionalData: aadOf(keyHash, templateSha256),
          tagLength: 128,
        },
        key,
        binary(wrap.wrapped, 'ciphertext', 17, 1024),
      ),
    )
  } catch {
    throw new WrapError(
      'wrong_secret',
      secret.kind === 'passphrase' ?
        'That passphrase does not open this lockbox'
      : 'This passkey does not open this lockbox',
    )
  }
  try {
    // The recipient key is derived, never read from the node: it must hash to what the wrap authenticated.
    let recipientKey: Bytes
    try {
      recipientKey = await publicKeyOf(await importPrivateKey(pkcs8, true))
    } catch {
      throw new WrapError('tampered', 'The wrapped key is damaged')
    }
    if (recipientKey.length !== PUBLIC_KEY_LENGTH || !equalBytes(await sha256(recipientKey), keyHash))
      throw new WrapError('tampered', 'The wrapped key does not match its public key')
    return { privateKey: await importPrivateKey(pkcs8, false), recipientKey, templateSha256 }
  } finally {
    pkcs8.fill(0)
  }
}
