// The vaults a person can work in: their own, those a vault role (theirs or a group's) opens, and those their admin role does.
// storage.vault.list has only the vaults an account may administer, so it is for the Vaults pages and for settings.
import { useWs } from '@/lib/query'
import type { WsModels } from '@/util/generated/wsContract'

export type ReachableVault = WsModels['AccessibleVault']

// One that waits for an identity check opens too: the check is asked for as it does.
export const opens = (v: ReachableVault) => v.browse || (v.identity_check.required && !v.identity_check.verified)
const opening = (data: { vaults: ReachableVault[] }) => data.vaults.filter(opens)

// Those whose files this account can open.
export const useOpenVaults = () => useWs('storage.vault.accessible.list', null, { staleTime: 60_000, select: opening })
