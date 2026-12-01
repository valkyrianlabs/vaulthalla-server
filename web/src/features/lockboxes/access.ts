'use client'

// Who sees Lockboxes (UI only; the daemon decides): the server announces `lockbox.v1` in meta.hello, and the account's
// admin role holds admin.lockbox.use (send and open your own) or admin.lockbox.manage_all (list, cancel and delete
// anyone's). Kept small: the nav signal is in every console route's first load.

import { useSession } from '@/lib/session'
import { meets } from '@/lib/permissions'
import { useHelloCapability } from '@/lib/hello'

export const LOCKBOX_CAPABILITY = 'lockbox.v1'
export const LOCKBOX_USE = 'admin.lockbox.use'
export const LOCKBOX_MANAGE_ALL = 'admin.lockbox.manage_all'

export const useLockboxAccess = () => {
  const user = useSession(state => state.user)
  return {
    userId: user?.id ?? null,
    userName: user?.name ?? '',
    use: meets(user, { permission: LOCKBOX_USE }),
    manageAll: meets(user, { permission: LOCKBOX_MANAGE_ALL }),
  }
}

export const useLockboxSignal = () => {
  const { use, manageAll } = useLockboxAccess()
  const allowed = use || manageAll
  return useHelloCapability(LOCKBOX_CAPABILITY, allowed) && allowed
}
