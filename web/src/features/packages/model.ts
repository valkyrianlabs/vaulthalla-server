import type { Tone } from '@/lib/tone'
import type { WsModels } from '@/util/generated/wsContract'
import type { Rule, Selection } from '@/features/packages/selection'
import type { LinkServer } from '@/features/shares/linkAddress'
import type { Transfers } from '@/features/transfers/model'

export type PackageState = WsModels['Package']['state']

export interface Contents {
  name: string
  kind: 'file' | 'dir'
  files: number
  size: number
}

export interface PackageInfo {
  id: string
  vaultId: number
  name: string
  recipient: string
  sender: string
  message: string
  state: PackageState
  // Null: until its owner ends it.
  until: string | null
  // Addresses that may open it with a one-time code; empty: whoever has the link.
  emails: string[]
  contents: Contents[]
  files: number
  size: number
  // Packed files that can't be sent any more (deleted, or no longer readable by whoever packed them).
  missing: number
  // Of the others: with new content, or somewhere else in the vault now.
  changed: number
  moved: number
  opens: number
  downloads: number
  lastDownload: string | null
  created: string
  // The linked server that hands it out. No url: not at the moment, and its link doesn't work until it does.
  via: LinkServer | null
  // Its sender may not send through it any more: its link there doesn't open, but it can be given back to this server.
  viaDenied: boolean
  // Whose it is. Somebody else's: listed for who manages sharing in the vault, without what is in it.
  owner: string
  mine: boolean
  // Whether its sender is told what became of downloads, and what did.
  notify: boolean
  transfers: Transfers
}

type WireItem = { name: string; type: 'file' | 'directory'; files: number; size_bytes: number }

export const toContents = (items: WireItem[]): Contents[] =>
  items.map(i => ({ name: i.name, kind: i.type === 'directory' ? 'dir' : 'file', files: i.files, size: i.size_bytes }))

export const toPackage = (p: WsModels['Package']): PackageInfo => ({
  id: p.id,
  vaultId: p.vault_id,
  name: p.name,
  recipient: p.recipient,
  sender: p.sender,
  message: p.message ?? '',
  state: p.state,
  until: p.until,
  emails: p.emails,
  contents: toContents(p.items),
  files: p.files,
  size: p.size_bytes,
  missing: p.missing,
  changed: p.changed,
  moved: p.moved,
  opens: p.opens,
  downloads: p.downloads,
  lastDownload: p.last_download_at,
  created: p.created_at,
  via: p.via,
  viaDenied: p.via_denied,
  owner: p.owner,
  mine: p.mine,
  notify: p.notify,
  transfers: p.transfers,
})

type WirePick = Omit<WireItem, 'type'> & { entry_id: number; include: boolean; path: string; type: 'file' | 'directory' }

export const toSelection = (picks: WirePick[]): Selection =>
  picks.map((p): Rule => ({ id: p.entry_id, include: p.include, path: p.path, name: p.name, kind: p.type === 'directory' ? 'dir' : 'file', size: p.size_bytes, files: p.files }))

export const STATE: Record<PackageState, { label: string; tone: Tone }> = {
  draft: { label: 'Draft', tone: 'neutral' },
  active: { label: 'Active', tone: 'ok' },
  paused: { label: 'Paused', tone: 'warn' },
  expired: { label: 'Expired', tone: 'warn' },
  ended: { label: 'Ended', tone: 'neutral' },
}
