'use client'

import { NAV, type NavSection, type NavSignal } from '@/components/shell/nav'
import { useSession } from '@/lib/session'
import { meets } from '@/lib/permissions'
import { useSyncConflictCount } from '@/features/syncConflicts/summary'
import { useManagedStorageSignal } from '@/features/managedStorage/signal'
import { useLockboxSignal } from '@/features/lockboxes/access'
import { rememberedSync, useSyncSignal } from '@/components/shell/syncSignal'
import { useUnsavedSettings } from '@/features/settings/draftStore'

export const useVisibleNav = (): NavSection[] => {
  const user = useSession(state => state.user)
  // "Sync conflicts" only appears while there are open conflicts this account can resolve (core filters the count).
  const conflicts = useSyncConflictCount()
  const cloudStorage = useManagedStorageSignal()
  const lockbox = useLockboxSignal()
  const sync = useSyncSignal()
  // Settings changed and not saved yet: they stay while the console is open, so the entry says that they wait.
  const unsaved = useUnsavedSettings()
  const signals: Record<NavSignal, boolean> = { syncConflicts: conflicts > 0, cloudStorage, lockbox, sync: sync.any ?? rememberedSync(user?.id) }
  return NAV.map(section => ({
    ...section,
    items: section.items
      .filter(item => meets(user, item.requires) && (!item.shownWhen || signals[item.shownWhen]))
      .map(item =>
        item.shownWhen === 'sync' ? { ...item, sign: sync.sign, waiting: sync.waiting }
        : item.href === '/settings' && unsaved ?
          { ...item, waiting: { count: unsaved, text: `${unsaved} unsaved change${unsaved === 1 ? '' : 's'}` } }
        : item,
      ),
  })).filter(section => section.items.length > 0)
}
