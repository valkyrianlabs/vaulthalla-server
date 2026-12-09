// Opaque copies (#554): the link row and which rows are worth showing. Kept apart from model.ts so the mirrors pages'
// shared queries can filter the list without loading the panel's wording (copy.ts): that stays in the panel's lazy chunk.
// Pure: see model.test.ts.
import type { Response } from '@/lib/ws/client'

export type OpaqueLink = Response<'mirror.opaque.list'>['links'][number]

// The rows the panel lists, newest first: open ones (offered, pending, linked, ending) and the copies this server
// keeps for an operator to remove (ended on the host's side); other finished ones stay in the CLI's list.
export const openLinks = (links: readonly OpaqueLink[]): OpaqueLink[] =>
  links
    .filter(l => l.state === 'offered' || l.state === 'pending' || l.state === 'linked' || l.state === 'ending' || (l.side === 'host' && l.state === 'ended'))
    .sort((a, b) => b.id - a.id)

// A vault's copies its deletion decides about (#554 slice G1): the key owner's offered and linked rows.
export const copiesToDecide = (links: readonly OpaqueLink[]): OpaqueLink[] =>
  links.filter(l => l.side === 'core' && (l.state === 'offered' || l.state === 'linked'))
