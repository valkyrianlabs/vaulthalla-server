// The Lockboxes page's words and rules (design/core/lockbox.md, "States", "Commands"). Pure: see model.test.ts. The
// daemon enforces who may do what; these only decide what to offer.

import { base64UrlEncode } from '../lockbox/link.ts'

export type LockboxState = 'open' | 'sealed' | 'collected' | 'revoked' | 'expired' | 'lost'
export type OpenerKind = 'device' | 'console'
export type LockboxTone = 'ok' | 'info' | 'warn' | 'neutral' | 'accent'

// What a row needs (WsModels['Lockbox'] carries more).
export interface LockboxRow {
  id: string
  owner_id: number
  title: string
  state: LockboxState
  opener_kind: OpenerKind
  opener_device_id: number | null
  created_at: number
  expires_at: number
  sealed_at: number | null
  sealed_until: number | null
  closed_at: number | null
}

export const STATE_LABEL: Record<LockboxState, string> = {
  open: 'Waiting',
  sealed: 'Ready to open',
  collected: 'Opened',
  revoked: 'Cancelled',
  expired: 'Expired',
  lost: 'Lost',
}

export const STATE_TONE: Record<LockboxState, LockboxTone> = {
  open: 'info',
  sealed: 'accent',
  collected: 'ok',
  revoked: 'neutral',
  expired: 'warn',
  lost: 'warn',
}

// One plain sentence per state. `opener` is who opens it ("this console" or the device's name).
export const stateText = (row: Pick<LockboxRow, 'state' | 'sealed_at' | 'opener_kind'>, opener: string): string => {
  switch (row.state) {
    case 'open':
      return 'The link works until it is used or expires. Nothing has been sent yet.'
    case 'sealed':
      return row.opener_kind === 'console' ?
          'The answer arrived, sealed. Open it here, then delete it from the server.'
        : `The answer arrived, sealed. Open it in Vaulthalla Desktop on ${opener}.`
    case 'collected':
      return 'Opened and deleted from the server.'
    case 'revoked':
      return 'Cancelled. The link stopped working and anything sent was wiped.'
    case 'expired':
      return row.sealed_at ?
          'Not opened in time, so the server wiped the answer.'
        : 'The link expired before anyone used it.'
    case 'lost':
      return 'The server restarted before the answer was opened, so it is gone. Send the request again.'
  }
}

export type RowAction = 'open' | 'revoke' | 'delete' | 'send_again'

const TERMINAL: LockboxState[] = ['collected', 'revoked', 'expired', 'lost']
export const isTerminal = (state: LockboxState) => TERMINAL.includes(state)

// `mine`: the signed-in account owns it. `manageAll`: admin.lockbox.manage_all (revoke and delete anyone's, never open).
export const actionsFor = (
  row: Pick<LockboxRow, 'state' | 'opener_kind'>,
  { mine, manageAll }: { mine: boolean; manageAll: boolean },
): RowAction[] => {
  const out: RowAction[] = []
  if (mine && row.state === 'sealed' && row.opener_kind === 'console') out.push('open')
  if (mine && (row.state === 'lost' || row.state === 'expired')) out.push('send_again')
  if ((mine || manageAll) && (row.state === 'open' || row.state === 'sealed')) out.push('revoke')
  if ((mine || manageAll) && isTerminal(row.state)) out.push('delete')
  return out
}

export const openerText = (
  row: Pick<LockboxRow, 'opener_kind' | 'opener_device_id'>,
  deviceNames: ReadonlyMap<number, string>,
): string => {
  if (row.opener_kind === 'console') return 'This console'
  const name = row.opener_device_id !== null ? deviceNames.get(row.opener_device_id) : undefined
  return name ?? 'A paired device'
}

// `<origin>/lockbox#<token>.<base64url recipient key>`: lockbox.create answers `public_url_path` (`/lockbox#<token>`);
// the key is added here and never reaches the server.
export const lockboxLink = (origin: string, publicUrlPath: string, publicKey: Uint8Array): string => {
  if (!publicUrlPath.startsWith('/lockbox#')) throw new Error('Unexpected link from the server')
  return `${new URL(publicUrlPath, origin).toString()}.${base64UrlEncode(publicKey)}`
}

// A short message the owner can paste into an email or chat with the link.
export const clientMessage = ({
  link,
  title,
  from,
  expires,
}: {
  link: string
  title: string
  from: string
  expires: string
}): string =>
  [
    `${from.trim() || 'I'} would like you to send "${title.trim()}" through this one-time secure link:`,
    '',
    link,
    '',
    `What you type is encrypted in your browser before it leaves it, and only ${from.trim() ? 'they' : 'I'} can open it. The link works once and expires ${expires}.`,
  ].join('\n')

export const EXPIRY_DAYS = [1, 3, 7, 14, 30] as const
export const DEFAULT_EXPIRY_DAYS = 7
export const expiryLabel = (days: number) => (days === 1 ? '1 day' : `${days} days`)

// A lockbox.changed push: {lockbox_id, state}. Anything else is ignored.
export const readChanged = (message: Record<string, unknown>): { id: string; state: string } | null => {
  if (message.command !== 'lockbox.changed') return null
  const data = message.data
  if (!data || typeof data !== 'object') return null
  const { lockbox_id, state } = data as Record<string, unknown>
  return typeof lockbox_id === 'string' && typeof state === 'string' ? { id: lockbox_id, state } : null
}
