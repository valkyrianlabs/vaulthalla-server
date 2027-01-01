// The vaults a person can work in: their own, those a vault role (theirs or a group's) opens, and those their admin role does.
// storage.vault.list has only the vaults an account may administer, so it is for the Vaults pages and for settings.
import { useWs } from '@/lib/query'
import type { WsModels } from '@/util/generated/wsContract'

export type ReachableVault = WsModels['AccessibleVault']

// How often a page that shows whether a vault's syncs work reads it again.
export const VAULT_POLL_MS = 30_000

// One that waits for an identity check opens too: the check is asked for as it does.
export const opens = (v: ReachableVault) => v.browse || (v.identity_check.required && !v.identity_check.verified)
const opening = (data: { vaults: ReachableVault[] }) => data.vaults.filter(opens)

// Those whose files this account can open. `refetchInterval`: for a page that says whether their syncs work.
export const useOpenVaults = (refetchInterval?: number) => useWs('storage.vault.accessible.list', null, { staleTime: 60_000, refetchInterval, select: opening })

// Every one of them, also those whose files it can't open.
export const useReachedVaults = (refetchInterval?: number) => useWs('storage.vault.accessible.list', null, { refetchInterval, select: data => data.vaults })
