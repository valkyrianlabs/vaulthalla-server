// Opaque copies (#554): the link row and which rows are worth showing. Kept apart from model.ts so the mirrors pages'
// shared queries can filter the list without loading the panel's wording (copy.ts): that stays in the panel's lazy chunk.
// Pure: see model.test.ts.
import type { Response } from '@/lib/ws/client'

export type OpaqueLink = Response<'mirror.opaque.list'>['links'][number]

// The rows the panel lists: open ones (offered, pending, linked), newest first; finished ones stay in the CLI's list.
export const openLinks = (links: readonly OpaqueLink[]): OpaqueLink[] =>
  links.filter(l => l.state === 'offered' || l.state === 'pending' || l.state === 'linked').sort((a, b) => b.id - a.id)
