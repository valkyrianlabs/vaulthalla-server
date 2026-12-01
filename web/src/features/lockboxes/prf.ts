'use client'

// The passkey side of the console opener: a WebAuthn assertion run only for its PRF output (design/core/lockbox.md,
// "Openers"). The assertion itself is never sent anywhere: the challenge is random and local, and nothing but the
// 32-byte PRF result leaves this function.
//
// Relying party: the browser's default, this page's host. The console's passkeys are registered for
// auth.webauthn.rp_id, which is the console's host in every supported setup; where an operator set a parent domain the
// browser simply offers no passkey and the console falls back to a passphrase. No credential list is asked of the
// server (a signed-in socket has no command that answers one without starting a sign-in or step-up ceremony), so the
// create ceremony lets the person pick a passkey (passkeys that support PRF are discoverable) and the open ceremony asks
// for the one recorded in the wrap.

import { base64urlToBytes, bytesToBase64url, webauthnSupported } from '@/lib/webauthn'

// true / false when the browser says (getClientCapabilities), null when it can't tell (then only trying shows it).
export const prfSupport = async (): Promise<boolean | null> => {
  if (!webauthnSupported() || !window.isSecureContext) return false
  const getCaps = (PublicKeyCredential as unknown as { getClientCapabilities?: () => Promise<Record<string, boolean>> })
    .getClientCapabilities
  if (typeof getCaps !== 'function') return null
  try {
    const caps = await getCaps.call(PublicKeyCredential)
    return 'extension:prf' in caps ? Boolean(caps['extension:prf']) : null
  } catch {
    return null
  }
}

export interface PrfResult {
  output: Uint8Array<ArrayBuffer>
  credentialId: string // base64url
}

type PrfExtensionResults = { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer | ArrayBufferView } } }

const copyBytes = (value: ArrayBuffer | ArrayBufferView): Uint8Array<ArrayBuffer> =>
  value instanceof ArrayBuffer ?
    new Uint8Array(value.slice(0))
  : new Uint8Array(new Uint8Array(value.buffer, value.byteOffset, value.byteLength))

// Evaluates the passkey's PRF at `salt` with user verification. Null when the passkey answered without a PRF result
// (it can't protect a lockbox). Throws the browser's DOMException when the person cancels or no passkey is available.
export const evaluatePrf = async ({
  salt,
  credentialId,
  signal,
}: {
  salt: Uint8Array
  credentialId?: string
  signal?: AbortSignal
}): Promise<PrfResult | null> => {
  const options = {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    timeout: 120_000,
    userVerification: 'required' as const,
    allowCredentials: credentialId ? [{ type: 'public-key' as const, id: base64urlToBytes(credentialId) }] : [],
    extensions: { prf: { eval: { first: new Uint8Array(salt) } } },
  }
  const credential = (await navigator.credentials.get({
    publicKey: options as PublicKeyCredentialRequestOptions,
    signal,
  })) as PublicKeyCredential | null
  if (!credential) return null
  const results = credential.getClientExtensionResults() as PrfExtensionResults
  const first = results.prf?.results?.first
  if (!first) return null
  const output = copyBytes(first)
  return output.length >= 32 ? { output, credentialId: bytesToBase64url(credential.rawId) } : null
}
