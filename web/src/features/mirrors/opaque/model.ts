// Opaque copies (#554; ws mirror.opaque.*, ops::opaque_mirrors): the pure parts of the console's panel. What a row's
// side and state read as, which rows are worth showing, and which action a row offers. Pure: see model.test.ts.
// Imports by relative path with the .ts extension (node --test).
import { OPAQUE_MIRROR_COPY as C } from './copy.ts'
import type { OpaqueLink } from './links.ts'

export { openLinks, type OpaqueLink } from './links.ts'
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
  ending: { label: C.stateEnding, tone: 'info' },
  ended: { label: C.stateEnded, tone: 'neutral' },
  removed: { label: C.stateRemoved, tone: 'neutral' },
}

export const serverName = (link: Pick<OpaqueLink, 'peer'>) => link.peer?.name || C.unnamedServer

// Who holds what, from this server's side: "offered to vps", "held by vps", "offered by core", "held here for core".
export const sideSentence = (link: Pick<OpaqueLink, 'side' | 'state' | 'peer'>): string => {
  const server = serverName(link)
  if (link.side === 'core') return link.state === 'linked' || link.state === 'ending' ? C.heldBy(server) : C.offeredTo(server)
  return link.state === 'linked' || link.state === 'ended' ? C.heldFor(server) : C.offeredBy(server)
}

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
  generation_refused: C.reasonGenerationRefused,
  publish_error: C.reasonPublishError,
  host_copy_missing: C.reasonCopyMissing,
  peer_revoked: C.reasonPeerRevoked,
  host_chain_rolled_back: C.reasonRolledBack,
  host_chain_diverged: C.reasonDiverged,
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
// The publisher service's schedule (#554 slice E2): when it tries a copy that is behind again (null when nothing is
// scheduled), the last error of one that is behind or failed, and whether it waits on a person (failed: never retried
// until Sync now).
export const nextAttemptOf = (p: Pick<OpaquePublish, 'state' | 'next_attempt_at'>): number | null =>
  p.state === 'behind' ? (p.next_attempt_at ?? null) : null
export const lastErrorOf = (p: Pick<OpaquePublish, 'state' | 'detail'>): string | null =>
  (p.state === 'behind' || p.state === 'failed') && p.detail ? C.lastError(p.detail) : null
export const waitsOnPerson = (p: Pick<OpaquePublish, 'state'>): boolean => p.state === 'failed'
export const publishOf = (link: Pick<OpaqueLink, 'side' | 'state' | 'publish'>): OpaquePublish | null =>
  link.side === 'core' && link.state === 'linked' && link.publish ? link.publish : null

// What a person here can do with a row: answer an offer made to this server, cancel one this server made that the
// other has not accepted, publish to an accepted copy this server is the key owner of (and end it: mayEnd), or remove a
// copy this server holds (linked, or kept after its link ended).
export type OpaqueAction = 'answer' | 'cancel' | 'sync' | 'remove' | null
export const actionFor = (link: Pick<OpaqueLink, 'side' | 'state'>): OpaqueAction => {
  if (link.side === 'host' && link.state === 'pending') return 'answer'
  if (link.side === 'core' && link.state === 'offered') return 'cancel'
  if (link.side === 'core' && link.state === 'linked') return 'sync'
  if (link.side === 'host' && (link.state === 'linked' || link.state === 'ended')) return 'remove'
  return null
}
// The sentence under a row that is ending (the core's) or kept after its link ended (the host's); null otherwise.
export const endNote = (link: Pick<OpaqueLink, 'side' | 'state' | 'remove_copy'>): string | null => {
  if (link.state === 'ending') return C.endingNote(link.remove_copy === true)
  if (link.side === 'host' && link.state === 'ended') return C.keptNote
  return null
}

// ---- ending a copy (mirror.opaque.end): an accepted copy this server is the key owner of, whatever its publish state
// (a rolled-back, diverged or missing copy included) and whether or not its vault still exists. The choice is the
// person's: there is no default, so the payload needs one.
export type EndChoice = 'remove' | 'keep'
export const mayEnd = (link: Pick<OpaqueLink, 'side' | 'state'>): boolean => link.side === 'core' && link.state === 'linked'
export const endPayload = (link: Pick<OpaqueLink, 'id'>, choice: EndChoice) => ({ link: link.id, remove_copy: choice === 'remove' })

// ---- offering a vault (mirror.opaque.offer)

// The peer.hello feature a server must name before it can be offered a copy (peer::kFeatureOpaqueCopy).
export const OPAQUE_COPY_FEATURE = 'opaque_copy'

type OfferPeer = { id: number; revoked: boolean; health: { connected: boolean; features: readonly string[] | null } }
type OfferMirrored = {
  vault_id: number
  role: string
  peer: { id: number } | null
  start: { side: string; peer_id: number } | null
}
type OfferLink = Pick<OpaqueLink, 'side' | 'state' | 'vault_id' | 'peer_id'>

// Vaults this server may offer: its own, not a copy of another server's vault held here (a mirror or an orphaned copy,
// or one whose mirror is starting from the other side). The server checks the rest and refuses in words.
export const offerVaults = <V extends { id: number }>(vaults: readonly V[], mirrored: readonly OfferMirrored[]): V[] => {
  const notOurs = new Set(
    mirrored
      .filter(m => m.role === 'mirror' || m.role === 'orphaned' || (m.role === 'starting' && m.start?.side === 'mirror'))
      .map(m => m.vault_id),
  )
  return vaults.filter(v => !notOurs.has(v.id))
}

// Why a linked server can't be offered a vault now, from what the console already holds (peer.list, the opaque rows
// and the mirror list; no extra read): revoked, link down (its hello is only known while connected), a version whose
// hello does not name the feature, or it holds the vault already. Null when it can be offered.
export type Unavailable = 'revoked' | 'link_down' | 'no_feature' | 'holds'
export const UNAVAILABLE_TEXT: Readonly<Record<Unavailable, string>> = {
  revoked: C.whyRevoked,
  link_down: C.whyLinkDown,
  no_feature: C.whyNoFeature,
  holds: C.whyHolds,
}
export const whyUnavailable = (
  peer: OfferPeer,
  vaultId: number | null,
  links: readonly OfferLink[],
  mirrored: readonly OfferMirrored[],
): Unavailable | null => {
  if (peer.revoked) return 'revoked'
  if (!peer.health.connected) return 'link_down'
  if (!(peer.health.features ?? []).includes(OPAQUE_COPY_FEATURE)) return 'no_feature'
  if (vaultId != null) {
    const open = ['offered', 'linked', 'ending']
    if (links.some(l => l.side === 'core' && l.vault_id === vaultId && l.peer_id === peer.id && open.includes(l.state))) return 'holds'
    if (
      mirrored.some(
        m => m.vault_id === vaultId && ((m.role === 'core' && m.peer?.id === peer.id) || (m.role === 'starting' && m.start?.peer_id === peer.id)),
      )
    )
      return 'holds'
  }
  return null
}

// The optional retention: blank is the server's default; otherwise a whole number from 1 to 1000.
export const parseRetention = (text: string): { ok: true; value: number | undefined } | { ok: false } => {
  const t = text.trim()
  if (!t) return { ok: true, value: undefined }
  if (!/^\d{1,4}$/.test(t)) return { ok: false }
  const n = Number(t)
  return n >= 1 && n <= 1000 ? { ok: true, value: n } : { ok: false }
}

export const offerPayload = (vaultId: number, peerId: number, retention: number | undefined) => ({
  vault_id: vaultId,
  peer: String(peerId),
  ...(retention === undefined ? {} : { retention }),
})

// A typed refusal in the console's words (copy.ts), or null to show the server's own sentence with its code. An offer
// not accepted yet is cancelled on the key owner's side and declined on the holding side.
export const refusalSentence = (code: string | null | undefined, side: 'core' | 'host' = 'core'): string | null => {
  if (!code) return null
  if (code === 'opaque_offer_open' && side === 'host') return C.refusedOfferOpenHere
  return C.refused[code] ?? null
}
