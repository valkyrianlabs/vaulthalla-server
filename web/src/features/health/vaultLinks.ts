'use client'

import { useWs } from '@/lib/query'
import { hasAdminPermission, isSuperAdminUser } from '@/lib/permissions'
import { useSession } from '@/lib/session'

const VIEW_STATS = ['admin.vaults.user.view_stats', 'admin.vaults.admin.view_stats']

// Health names every vault of the server, also those this account may not open: these are told in plain text. Until the list of
// its vaults is there nothing is a link, so none leads to a refusal. `sync`: the vault's Sync tab, whose readings are its owner's
// and those who may view a vault's statistics. `ask`: whether there is a vault to ask about.
export const useVaultLinks = (ask: boolean) => {
  const me = useSession(state => state.user)
  const vaults = useWs('storage.vault.list', null, { enabled: ask, retry: false, staleTime: 60_000 })
  const stats = isSuperAdminUser(me) || VIEW_STATS.some(p => hasAdminPermission(me, p))
  return (id: number, sync = false) => {
    const vault = vaults.data?.vaults.find(v => v.id === id)
    return vault !== undefined && (!sync || stats || vault.owner_id === me?.id)
  }
}
