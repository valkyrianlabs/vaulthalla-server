// Opaque copies (#554; ws mirror.opaque.*, ops::opaque_mirrors): the pure parts of the console's panel. What a row's
// side and state read as, which rows are worth showing, and which action a row offers. Pure: see model.test.ts.
// Imports by relative path with the .ts extension (node --test).
import type { Response } from '@/lib/ws/client'
import { OPAQUE_MIRROR_COPY as C } from './copy.ts'

export type OpaqueLink = Response<'mirror.opaque.list'>['links'][number]
export type OpaqueState = OpaqueLink['state']
export type Tone = 'ok' | 'info' | 'warn' | 'danger' | 'neutral' | 'unknown'

// Every read an opaque copy change can affect.
export const OPAQUE_READS = ['mirror.opaque.list', 'mirror.opaque.pending', 'mirror.opaque.get'] as const

export const STATE_TEXT: Readonly<Record<OpaqueState, { label: string; tone: Tone }>> = {
  offered: { label: C.stateOffered, tone: 'info' },
  pending: { label: C.statePending, tone: 'warn' },
  linked: { label: C.stateLinked, tone: 'ok' },
  declined: { label: C.stateDeclined, tone: 'neutral' },
  cancelled: { label: C.stateCancelled, tone: 'neutral' },
  expired: { label: C.stateExpired, tone: 'neutral' },
  failed: { label: C.stateFailed, tone: 'danger' },
}

export const serverName = (link: Pick<OpaqueLink, 'peer'>) => link.peer?.name || C.unnamedServer

// Who holds what, from this server's side: "offered to vps", "held by vps", "offered by core", "held here for core".
export const sideSentence = (link: Pick<OpaqueLink, 'side' | 'state' | 'peer'>): string => {
  const server = serverName(link)
  if (link.side === 'core') return link.state === 'linked' ? C.heldBy(server) : C.offeredTo(server)
  return link.state === 'linked' ? C.heldFor(server) : C.offeredBy(server)
}

// The rows the panel lists: open ones (offered, pending, linked), newest first; finished ones stay in the CLI's list.
export const openLinks = (links: readonly OpaqueLink[]): OpaqueLink[] =>
  links.filter(l => l.state === 'offered' || l.state === 'pending' || l.state === 'linked').sort((a, b) => b.id - a.id)

// What a person here can do with a row: answer an offer made to this server, or cancel one this server made that the
// other has not accepted. Nothing for a linked copy (removing one is not built yet).
export type OpaqueAction = 'answer' | 'cancel' | null
export const actionFor = (link: Pick<OpaqueLink, 'side' | 'state'>): OpaqueAction => {
  if (link.side === 'host' && link.state === 'pending') return 'answer'
  if (link.side === 'core' && link.state === 'offered') return 'cancel'
  return null
}
