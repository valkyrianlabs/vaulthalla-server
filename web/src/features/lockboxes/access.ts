'use client'

// Who sees Lockboxes (UI only; the daemon decides): the server announces `lockbox.v1` in meta.hello, and the account's
// admin role holds admin.lockbox.use (send and open your own) or admin.lockbox.manage_all (list, cancel and delete
// anyone's). Kept small: the nav signal is in every console route's first load.

import { useEffect } from 'react'
import { useSession } from '@/lib/session'
import { meets } from '@/lib/permissions'
import { useHello } from '@/lib/hello'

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

// What the server said last, for this account (as syncSignal.ts does): the sidebar's entry stands there as the page is drawn, and what is
// below it doesn't move.
const MEMORY = 'vaulthalla-ui-lockbox-entry'
const remembered = (user: number | null) => {
  try {
    return user !== null && localStorage.getItem(MEMORY) === String(user)
  } catch {
    return false
  }
}
const remember = (user: number | null, known: boolean) => {
  try {
    if (known && user !== null) localStorage.setItem(MEMORY, String(user))
    else localStorage.removeItem(MEMORY)
  } catch {
    // Then the entry comes with the server's answer.
  }
}

export const useLockboxSignal = () => {
  const { userId, use, manageAll } = useLockboxAccess()
  const allowed = use || manageAll
  const known = useHello(allowed).data?.capabilities.includes(LOCKBOX_CAPABILITY)
  useEffect(() => {
    if (known !== undefined) remember(userId, known)
  }, [userId, known])
  return allowed && (known ?? remembered(userId))
}
