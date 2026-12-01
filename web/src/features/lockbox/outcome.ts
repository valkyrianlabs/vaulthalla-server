// How the public page reads the node's answers and refusals. Pure (no ws client import): see outcome.test.ts.

export type ClosedState = 'sealed' | 'collected' | 'revoked' | 'expired' | 'lost' | 'unknown'

// `lockbox.public.open`'s state: open, or the reason the link no longer works. A state this page does not know is
// treated as closed, never as open.
export const readState = (state: unknown): 'open' | ClosedState => {
  switch (state) {
    case 'open':
    case 'sealed':
    case 'collected':
    case 'revoked':
    case 'expired':
    case 'lost':
      return state
    default:
      return 'unknown'
  }
}

// A refusal as WsError carries it (kind from the envelope status + data.code, the server's sentence, the code and
// the refusal's data). Structural so this module stays free of the client.
export interface RefusalLike {
  kind?: string
  code?: string
  message?: string
  data?: Record<string, unknown>
}

export type Outcome =
  | { kind: 'not_found' } // unknown token
  | { kind: 'closed' } // no longer open (sealed, revoked, expired): ask the node for the state
  | { kind: 'rate_limited'; retryAfter: number | null }
  | { kind: 'unconfirmed' } // no answer: the node may or may not have taken it
  | { kind: 'refused'; message: string } // the node refused this request (invalid envelope, internal fault)

const seconds = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.ceil(value) : null)

// Today's limiter answers ERROR with no code and "Rate limit exceeded. Try again in Ns." (protocols/ws/Router.cpp);
// a `rate_limited` code with `retry_after` (seconds) is read first if the node sends one.
export const classify = (error: unknown): Outcome => {
  const e = (typeof error === 'object' && error !== null ? error : {}) as RefusalLike
  const message = typeof e.message === 'string' ? e.message : ''
  if (e.code === 'rate_limited' || /rate limit/i.test(message)) {
    const fromData = seconds(e.data?.retry_after) ?? seconds(e.data?.retry_after_seconds)
    const fromText = /try again in (\d+)\s*s/i.exec(message)
    return { kind: 'rate_limited', retryAfter: fromData ?? (fromText ? Number(fromText[1]) : null) }
  }
  if (e.kind === 'not_found') return { kind: 'not_found' }
  if (e.kind === 'conflict') return { kind: 'closed' }
  if (e.kind === 'timeout' || e.kind === 'disconnected') return { kind: 'unconfirmed' }
  return { kind: 'refused', message: message || 'The server refused the request' }
}
