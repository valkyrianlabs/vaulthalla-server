// Step-up (#359; core auth/stepup/StepUp.hpp, MFA design note section 5.4). A sensitive command (its contract entry
// carries step_up: <family>) may refuse with data.code step_up_required and the data below; the console confirms the
// person with auth.stepup.begin / auth.stepup.finish (a passkey, or the password with an authenticator code, or for an
// account without MFA the password alone) and resends the request. The server decides everything: which methods count,
// how long a grant lasts, and that a grant for one session, family or target never serves another.

export type StepUpFamily =
  | 'keys'
  | 'device.trust'
  | 'account.credentials'
  | 'identity.admin'
  | 'secrets'
  | 'settings'
  | 'data.destroy'
  | 'connector.trust'
  | 'identity'

export type StepUpMethod = 'webauthn' | 'password_totp' | 'password'

export interface StepUpRequest {
  family: StepUpFamily
  target: string | null
  methods: StepUpMethod[] // empty: nothing this session can answer with (a device, an agent, or no factor for it)
  max_age_seconds: number
  // Family identity (design/core/identity-gates.md): the protected vault being opened, and, when wrong answers paused
  // the check (identity_check_paused), how long until it can be tried again.
  vault_id: number | null
  paused_for: number | null
}

const FAMILIES: readonly StepUpFamily[] = [
  'keys',
  'device.trust',
  'account.credentials',
  'identity.admin',
  'secrets',
  'settings',
  'data.destroy',
  'connector.trust',
  'identity',
]
const METHODS: readonly StepUpMethod[] = ['webauthn', 'password_totp', 'password']

// The refusal's data, when it is a step-up refusal (a narrow guard: refusal data is not in the generated contract).
// identity_check_paused (five wrong identity answers) reads as an identity request that can't be answered yet.
export const readStepUp = (code: string | undefined, data: unknown): StepUpRequest | null => {
  if ((code !== 'step_up_required' && code !== 'identity_check_paused') || !data || typeof data !== 'object') return null
  const r = data as Record<string, unknown>
  const positive = (value: unknown) => (typeof value === 'number' && value > 0 ? value : null)
  if (code === 'identity_check_paused')
    return { family: 'identity', target: null, methods: [], max_age_seconds: 600, vault_id: positive(r.vault_id), paused_for: positive(r.retry_after_seconds) ?? 900 }
  if (!FAMILIES.includes(r.family as StepUpFamily)) return null
  const methods = Array.isArray(r.methods) ? r.methods.filter((m): m is StepUpMethod => METHODS.includes(m as StepUpMethod)) : []
  return {
    family: r.family as StepUpFamily,
    target: typeof r.target === 'string' ? r.target : null,
    methods,
    max_age_seconds: typeof r.max_age_seconds === 'number' ? r.max_age_seconds : 300,
    vault_id: r.family === 'identity' ? positive(r.vault_id) : null,
    paused_for: null,
  }
}

// What the person is confirming, in the console's words.
export const STEP_UP_ACTION: Readonly<Record<StepUpFamily, string>> = {
  keys: 'Handle vault encryption keys',
  'device.trust': 'Trust a device',
  'account.credentials': 'Change sign-in credentials',
  'identity.admin': 'Change accounts, roles or groups',
  secrets: 'Change stored secrets and credentials',
  settings: 'Change server settings',
  'data.destroy': 'Permanently remove data',
  'connector.trust': 'Let an app connect to this server remotely',
  identity: 'Open a protected vault',
}

// The commands whose identity refusal changes a gate rather than opening a vault's contents: dismissing their check
// stays on the page.
const IDENTITY_CHANGES = new Set(['vault.identity.set', 'settings.update'])
export const identityOpensVault = (command: string | undefined): boolean => !command || !IDENTITY_CHANGES.has(command)

// "try again in 12 minutes" for a paused identity check.
export const identityPausedText = (seconds: number): string => {
  const minutes = Math.max(1, Math.ceil(seconds / 60))
  return `Too many failed identity checks. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}. You are still signed in.`
}

// The dialog's sentence for one request. Linking two servers asks for the device.trust family too (bound to the
// request or the address: peer.pairing.approve:… / peer.link.start:…), but trusts a server, not a device. Mirroring a
// vault gives a linked server its keys (keys, mirror.add:<vault>); an opaque copy gives it the ciphertext (keys,
// mirror.opaque.offer:<vault>); ending one may remove the other server's copy
// (data.destroy, mirror.cancel:<vault>), as may ending an opaque copy (data.destroy, mirror.opaque.end:<link>) or
// removing one held here (mirror.opaque.remove:<link>); taking over as a vault's core may leave the old core's last changes behind
// (data.destroy, mirror.takeover:<vault>); relinking decides which server's data is the vault's truth (keys,
// mirror.relink:<vault>); a vault's buckets change with vault.remote.add|remove|attach|detach|abort:<vault> (keys).
export const stepUpAction = (request: Pick<StepUpRequest, 'family' | 'target'>, command?: string): string => {
  const target = request.target ?? ''
  if (request.family === 'identity' && !identityOpensVault(command)) return 'Change a protected vault’s identity check'
  if (request.family === 'device.trust' && target.startsWith('peer.')) {
    if (target.startsWith('peer.introduction.set:')) return 'Change address sharing and automatic price pairing through this server'
    if (target.startsWith('peer.proxy.set:')) return 'Let one of the two servers hand out the other’s links'
    if (target.endsWith(':proxy')) return 'Link this server with another server, and let one hand out the other’s links'
    if (target.endsWith(':upgrade')) return 'Upgrade this API-only link to full trust'
    if (target.endsWith(':api')) return 'Link this server for read-only prices'
    return 'Link this server with another server'
  }
  if (request.family === 'keys' && target.startsWith('vault.remote.')) {
    if (target.startsWith('vault.remote.add:')) return 'Add a bucket to this vault'
    if (target.startsWith('vault.remote.remove:')) return 'Remove a bucket from this vault'
    if (target.startsWith('vault.remote.attach:')) return 'Move this vault to a bucket'
    if (target.startsWith('vault.remote.detach:')) return 'Stop using this vault’s bucket'
    return 'Stop a change of this vault’s buckets' // vault.remote.abort
  }
  if (request.family === 'keys' && target.startsWith('mirror.add:')) return 'Give a linked server this vault’s keys'
  if (request.family === 'keys' && target.startsWith('mirror.opaque.offer:')) return 'Offer this vault to a linked server as an opaque copy'
  if (request.family === 'keys' && target.startsWith('mirror.relink:')) return 'Relink a vault with a linked server'
  if (request.family === 'data.destroy' && target.startsWith('mirror.cancel:')) return 'End a vault’s mirror'
  if (request.family === 'data.destroy' && target.startsWith('mirror.opaque.end:')) return 'Remove an opaque copy on a linked server'
  if (request.family === 'data.destroy' && target.startsWith('mirror.opaque.remove:')) return 'Remove an opaque copy held here'
  if (request.family === 'data.destroy' && target.startsWith('mirror.takeover:')) return 'Take over as a vault’s core'
  return STEP_UP_ACTION[request.family]
}

// Target-bound families confirm one exact action, once; the others hold for the grant window.
export const isTargetBound = (family: StepUpFamily): boolean =>
  family === 'keys' || family === 'device.trust' || family === 'data.destroy' || family === 'connector.trust'

export const stepUpWindowText = (request: StepUpRequest): string => {
  if (isTargetBound(request.family)) return 'This confirms this one change.'
  if (request.family === 'identity') {
    const minutes = Math.max(1, Math.round(request.max_age_seconds / 60))
    return `Protected vaults stay open while you use them, and ask again after ${minutes} minute${minutes === 1 ? '' : 's'} idle.`
  }
  const minutes = Math.max(1, Math.round(request.max_age_seconds / 60))
  return `Similar changes in the next ${minutes} minute${minutes === 1 ? '' : 's'} won’t ask again.`
}
