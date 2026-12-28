'use client'

import { create } from 'zustand'

// What the sidebar's Sync entry shows. Only this is in every route's first load: NavSync (features/vaults/progress),
// loaded after the page, follows the syncs and fills it in.
export interface NavSign {
  kind: 'moving' | 'trouble'
  percent: number | null
  text: string
}
interface SyncSignal {
  // There is a vault with a bucket to see.
  any: boolean
  // What the entry carries now.
  sign: NavSign | null
  // Changes made in a bucket without Vaulthalla that wait for a decision (features/outside/OutsideWatch).
  waiting: { count: number; text: string } | null
}

export const useSyncSignal = create<SyncSignal>(() => ({ any: false, sign: null, waiting: null }))
