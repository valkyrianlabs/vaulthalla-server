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
  // There is a vault with a bucket to see. null: the server hasn't said yet.
  any: boolean | null
  // What the entry carries now.
  sign: NavSign | null
  // Changes made in a bucket without Vaulthalla that wait for a decision (features/outside/OutsideWatch).
  waiting: { count: number; text: string } | null
}

export const useSyncSignal = create<SyncSignal>(() => ({ any: null, sign: null, waiting: null }))

// What it said last, for this account: with it the entry stands in the sidebar as the page is drawn, and what is below it doesn't
// move down when the server answers.
const MEMORY = 'vaulthalla-ui-sync-entry'
export const rememberedSync = (user: number | undefined) => {
  try {
    return user !== undefined && localStorage.getItem(MEMORY) === String(user)
  } catch {
    return false
  }
}
export const rememberSync = (user: number | undefined, any: boolean) => {
  try {
    if (any && user !== undefined) localStorage.setItem(MEMORY, String(user))
    else localStorage.removeItem(MEMORY)
  } catch {
    // Then the entry comes with the server's answer.
  }
}
