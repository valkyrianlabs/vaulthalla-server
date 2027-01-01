import { type Page } from '@playwright/test'
import { start } from '../helpers/healthServer'
import { NOW, type ScriptedRole } from '../helpers/scriptedWs'

// A server as an account sees it whose only access is a role on some vaults: storage.vault.list has nothing for it, and
// storage.vault.accessible.list has those vaults, each with whether its syncs work.

type Obj = Record<string, unknown>
const SINCE = NOW - 4 * 3600
export const REASON = 'S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>'

export const reached = (id: number, name: string, over: Obj = {}) => ({
  id, name, slug: `v${id}`, effective_fuse_name: name, type: 's3', description: '', quota: 0, owner_id: 1, owner: 'admin', is_active: true, created_at: '2026-01-01T00:00:00Z',
  browse: true, manage: false, via: ['vault_role'], vault_uid: null,
  identity_check: { required: false, by: null, allow_s3: false, allow_shares: false, verified: false, expires_in: null },
  sync_state: { state: 'ok', since: null, reason: null }, ...over,
})
// Nobody tells this account why.
export const FAILING = { state: 'failing', since: SINCE, reason: null }
export const STALLING = { state: 'stalling', since: SINCE, reason: null }

export const VAULTS = [
  reached(4, 'Photos', { sync_state: FAILING }),
  reached(5, 'Family tapes', { sync_state: STALLING }),
  reached(6, 'Documents', { type: 'local', sync_state: { state: 'unknown', since: null, reason: null } }),
  reached(8, 'Archive of the studio, 1994 to 2026', { browse: false }),
]
export const WELL = VAULTS.map(v => ({ ...v, sync_state: { state: 'ok', since: null, reason: null } }))

const file = (id: number, name: string, type: 'file' | 'directory', size: number) => ({ id, name, path: `/${name}`, type, size_bytes: size, created_at: NOW - 86_400, updated_at: NOW - 86_400, mime_type: type === 'file' ? 'image/jpeg' : null })

// `listed`: what storage.vault.list has, for an account that may view vaults as an admin.
export const open = async (page: Page, path: string, { role = false, vaults = VAULTS, listed = [] }: { role?: ScriptedRole; vaults?: Obj[]; listed?: Obj[] } = {}) => {
  const state = { vaults }
  const server = await start(
    page,
    role,
    {
      vaults: listed,
      also: {
        'storage.vault.accessible.list': null,
        'fs.dir.list': { vault: 'Photos', path: '/', entry: null, files: [file(1, 'Holidays', 'directory', 0), file(2, 'Cover.jpg', 'file', 4_200_000)] },
      },
      answer: command => (command === 'storage.vault.accessible.list' ? { data: { vaults: state.vaults } } : undefined),
    },
    path,
  )
  return { ...server, reach: state }
}
