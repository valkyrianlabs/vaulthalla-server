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

// How publishing to an accepted copy goes (the core's rows; null on the host's side and for an offer not accepted).
export type OpaquePublish = NonNullable<OpaqueLink['publish']>
export const PUBLISH_TEXT: Readonly<Record<OpaquePublish['state'], { label: string; tone: Tone }>> = {
  never: { label: C.publishNever, tone: 'neutral' },
  publishing: { label: C.publishPublishing, tone: 'info' },
  current: { label: C.publishCurrent, tone: 'ok' },
  behind: { label: C.publishBehind, tone: 'warn' },
  failed: { label: C.publishFailed, tone: 'danger' },
}
const REASON_TEXT: Readonly<Record<string, string>> = {
  host_busy: C.reasonHostBusy,
  peer_link_down: C.reasonLinkDown,
  host_unreachable: C.reasonUnreachable,
  nothing_published: C.reasonNothing,
  content_changed: C.reasonContentChanged,
}
// The sentence after the state: a known reason in words, any other as its code.
export const publishReason = (p: Pick<OpaquePublish, 'reason'>): string | null =>
  p.reason ? (REASON_TEXT[p.reason] ?? p.reason) : null
// What the copy can't restore in full: generations that name objects it was not sent (a catch-up's intermediate ones,
// whose overwritten content this server no longer had). Null when every generation it retains was sent whole.
export const incompleteNote = (p: Pick<OpaquePublish, 'incomplete_through' | 'generation'>): string | null => {
  if (p.incomplete_through == null) return null
  return p.generation != null && p.generation <= p.incomplete_through ?
      C.incompleteAll(p.incomplete_through)
    : C.incompleteFrom(p.incomplete_through)
}
export const publishOf = (link: Pick<OpaqueLink, 'side' | 'state' | 'publish'>): OpaquePublish | null =>
  link.side === 'core' && link.state === 'linked' && link.publish ? link.publish : null

// What a person here can do with a row: answer an offer made to this server, cancel one this server made that the
// other has not accepted, or publish to an accepted copy this server is the key owner of (removing one is not built).
export type OpaqueAction = 'answer' | 'cancel' | 'sync' | null
export const actionFor = (link: Pick<OpaqueLink, 'side' | 'state'>): OpaqueAction => {
  if (link.side === 'host' && link.state === 'pending') return 'answer'
  if (link.side === 'core' && link.state === 'offered') return 'cancel'
  if (link.side === 'core' && link.state === 'linked') return 'sync'
  return null
}
