// Lockbox public commands (design/core/lockbox.md, "Commands"), run on the anonymous `/ws/lockbox` socket. Typed by
// hand until the server's contract lists them; wsContractCheck.ts then compares these shapes with the generated ones.
// `state` is a plain string on purpose: whatever the contract declares (an enum or a string) satisfies it, and the
// page treats any state it does not know as closed.

export type LockboxState = 'open' | 'sealed' | 'collected' | 'revoked' | 'expired' | 'lost'

export interface LockboxPublicOpenPayload {
  token: string
}

export interface LockboxPublicOpenResponse {
  lockbox_id: string
  state: string
  // The template string exactly as stored; present only while the lockbox is open.
  template?: string | null
  expires_at?: string | number | null
}

export interface LockboxPublicSubmitPayload {
  token: string
  envelope: string // standard base64 of the LBX1 envelope
}

export interface LockboxPublicSubmitResponse {
  sealed_at?: string | number | null
}
