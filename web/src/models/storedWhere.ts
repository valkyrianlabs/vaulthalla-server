// Where a file or folder of an S3 vault is stored, as the file browser shows it. Apart from localSpace.ts, which only the lazy
// dialogs need: this is in the first load of /files and /share.

import type { WsModels } from '../util/generated/wsContract.ts'

// Hybrid vaults: chosen for what is at the top of the vault, and the same for everything in it.
export type Store = NonNullable<WsModels['FsEntry']['store']>

export const STORE_NAME: Readonly<Record<Store, string>> = { disk: 'Store on disk', cloud: 'Store in cloud' }

export interface Placed {
  kind: 'file' | 'dir'
  path: string
  onServer?: boolean
  kept?: boolean
  store?: Store
  leaving?: boolean
}

export const atTop = (path: string) => path.split('/').filter(Boolean).length === 1

// The mark beside a name, and nothing for what is simply here. In a folder that is stored in the cloud the line above the list
// says so for all of it.
export const placeOf = (e: Placed): { mark: 'cloud' | 'kept'; text: string } | null => {
  if (e.store === 'cloud')
    return atTop(e.path) ? { mark: 'cloud', text: e.leaving ? 'Stored in the cloud, still on this server for now' : 'Stored in the cloud' } : null
  if (e.kind === 'file' && e.onServer === false) return { mark: 'cloud', text: e.store ? 'In the cloud only' : 'In the buckets only' }
  return e.kept ? { mark: 'kept', text: 'Kept on this server' } : null
}

// Whether they can be stored on disk or in the cloud: all at the top of a hybrid vault.
export const canStore = (list: Placed[]) => list.length > 0 && list.every(e => e.store && atTop(e.path))

export const commonStore = (list: Placed[]) => (list.every(e => e.store === list[0]?.store) ? (list[0]?.store ?? null) : null)
