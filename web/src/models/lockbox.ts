// Lockbox public commands (design/core/lockbox.md, "Commands"), run on the anonymous `/ws/lockbox` socket: the shapes
// the server's contract declares (util/generated/wsContract.ts). The page treats any `state` it does not know as
// closed (features/lockbox/outcome.ts).
import type { WsContract } from '@/util/generated/wsContract'

export type LockboxState = 'open' | 'sealed' | 'collected' | 'revoked' | 'expired' | 'lost'

export type LockboxPublicOpenPayload = WsContract['lockbox.public.open']['payload']
export type LockboxPublicOpenResponse = WsContract['lockbox.public.open']['response']
export type LockboxPublicSubmitPayload = WsContract['lockbox.public.submit']['payload']
export type LockboxPublicSubmitResponse = WsContract['lockbox.public.submit']['response']
