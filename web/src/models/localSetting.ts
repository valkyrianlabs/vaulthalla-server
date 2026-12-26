// The setting of a file or folder of an S3 vault, as the file browser shows it. Apart from localSpace.ts, which only the lazy
// dialogs need: this is in the first load of /files and /share.

import type { WsModels } from '../util/generated/wsContract.ts'

export type LocalSetting = NonNullable<WsModels['FsKeepView']['setting']>

export const SETTING_NAME: Readonly<Record<LocalSetting, string>> = {
  vault: 'The vault’s setting',
  keep: 'Keep on server',
  bucket: 'Only in the bucket',
}

export interface Placed {
  kind: 'file' | 'dir'
  onServer?: boolean
  kept?: boolean
  localSetting?: LocalSetting
  leaving?: boolean
}

// The mark beside a name. Nothing for a file that is simply here, and for every vault where that is always so. A cloud: it is
// in the buckets only. The other cloud: it is to go, and still here.
export const placeOf = (e: Placed): { mark: 'cloud' | 'going' | 'kept'; text: string } | null =>
  e.kind === 'file' && e.onServer === false ? { mark: 'cloud', text: 'In the buckets only' }
  : e.localSetting === 'bucket' ?
    e.leaving ? { mark: 'going', text: 'Set to “Only in the bucket”, still on this server' }
    : { mark: 'cloud', text: 'Only in the bucket' }
  : e.kept || e.localSetting === 'keep' ? { mark: 'kept', text: 'Kept on this server' }
  : null

// Whether "Free server space" has anything to do: in a vault that keeps its files, only what is set to go can be freed.
export const canFree = (e: Placed) => (e.kept === undefined ? e.leaving === true : !e.kept && e.onServer !== false)

// The setting they all have, if they have one.
export const commonSetting = (list: Placed[]) =>
  list.length && list.every(e => e.localSetting === list[0].localSetting) ? (list[0].localSetting ?? null) : null
