// A lockbox link: `/lockbox#<token>.<base64url of the 65-byte recipient key>` (design/core/lockbox.md, "Link and
// token"). Both parts live in the fragment, which browsers never send to the server or put in `Referer`: the node never
// sees the key it is sealed to, so it cannot swap it without serving altered code. Pure: see link.test.ts.

import { importRecipientKey, PUBLIC_KEY_LENGTH } from './seal.ts'

export interface LockboxLink {
  token: string
  recipientKey: Uint8Array // 65 bytes, uncompressed SEC1, first byte 0x04
}

// `vhl_<uuid>_<secret>`, minted like share tokens (share::Token::generate): a hyphenated UUID lookup id and 32 random
// bytes in lowercase Crockford base32 (52 characters, no i, l, o or u).
const TOKEN = /^vhl_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}_[0-9a-hjkmnp-tv-z]{52}$/

export const isLockboxToken = (token: string) => TOKEN.test(token)

const B64URL = /^[A-Za-z0-9_-]*$/
const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

export const base64UrlEncode = (bytes: Uint8Array) => {
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0)
    const chunk = [18, 12, 6, 0].map(shift => B64URL_ALPHABET[(n >> shift) & 63]).join('')
    out += chunk.slice(0, Math.min(4, Math.ceil(((Math.min(3, bytes.length - i)) * 8) / 6)))
  }
  return out
}

// Unpadded base64url only, and canonical: the text must be exactly what encoding the decoded bytes gives back (no
// stray low bits in the last character), so one key has one spelling.
export const base64UrlDecode = (text: string): Uint8Array | null => {
  if (!B64URL.test(text) || text.length % 4 === 1) return null
  const out = new Uint8Array(Math.floor((text.length * 6) / 8))
  let bits = 0
  let value = 0
  let at = 0
  for (const char of text) {
    value = (value << 6) | B64URL_ALPHABET.indexOf(char)
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[at++] = (value >> bits) & 0xff
    }
    value &= (1 << bits) - 1
  }
  return base64UrlEncode(out) === text ? out : null
}

// `#<token>.<key>`, with or without the leading `#`. Shape only: importLockboxKey proves the key is a P-256 point.
export const parseLockboxHash = (hash: string): LockboxLink | null => {
  const fragment = hash.startsWith('#') ? hash.slice(1) : hash
  const parts = fragment.split('.')
  if (parts.length !== 2) return null
  const [token, key] = parts
  if (!isLockboxToken(token)) return null
  const recipientKey = base64UrlDecode(key)
  if (!recipientKey || recipientKey.length !== PUBLIC_KEY_LENGTH || recipientKey[0] !== 0x04) return null
  return { token, recipientKey }
}

// Null when the 65 bytes are not a point on P-256 (WebCrypto's import validates the point).
export const importLockboxKey = async (link: LockboxLink): Promise<CryptoKey | null> => {
  try {
    return await importRecipientKey(link.recipientKey)
  } catch {
    return null
  }
}

export const lockboxHash = (link: LockboxLink) => `#${link.token}.${base64UrlEncode(link.recipientKey)}`
