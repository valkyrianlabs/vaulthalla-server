'use client'

// An open folder follows its vault. The server tells of every change to one, whoever made it (fs.changed: the mount, another
// device, a sync), and the folder that is open is read again. Where it can't tell, because this account may not list the whole vault
// or the server is an older one, the folder is read now and then instead.

import { useEffect, useState } from 'react'
import { api } from '@/lib/session'
import { queryClient } from '@/lib/query'

const POLL_MS = 15_000
// Many files at once are many changes: the folder is read at a calm pace, and never in a hidden tab.
const SOON_MS = 300
const GAP_MS = 3_000

// How often the open folder is to be read besides; false while the server tells of changes. `sourceKey`: whose listings are in the
// cache under ['fs', sourceKey].
export const useFollowedVault = (vaultId: number | null, sourceKey: string): number | false => {
  const [told, setTold] = useState(false)
  useEffect(() => {
    if (vaultId === null) return
    let over = false
    let owed = false
    let reading = false
    let readAt = 0
    let timer: ReturnType<typeof setTimeout> | undefined
    const read = async () => {
      timer = undefined
      owed = false
      reading = true
      await queryClient.invalidateQueries({ queryKey: ['fs', sourceKey] })
      reading = false
      readAt = Date.now()
      if (owed) plan()
    }
    const plan = () => {
      owed = true
      if (over || reading || timer || document.hidden) return
      timer = setTimeout(() => {
        // Hidden meanwhile: it is read on the way back.
        if (document.hidden) timer = undefined
        else void read()
      }, Math.max(SOON_MS, readAt + GAP_MS - Date.now()))
    }
    const subscribe = () =>
      api.send('fs.changes.subscribe', { vault_ids: [vaultId] }).then(
        answer => !over && setTold(answer.vault_ids.includes(vaultId)),
        () => !over && setTold(false),
      )
    const offMessage = api.onMessage(message => {
      const data = message.command === 'fs.changed' ? (message.data as { vault_id?: number; subscribed?: boolean } | null) : null
      if (data?.vault_id !== vaultId) return
      if (data.subscribed === false) setTold(false)
      plan()
    })
    // A subscription ends with its socket, and what changed meanwhile nobody told.
    let lost = false
    const offStatus = api.subscribe(status => {
      if (status !== 'open') {
        lost = true
        setTold(false)
      } else if (lost) {
        lost = false
        void subscribe()
        plan()
      }
    })
    const seen = () => {
      if (!document.hidden && owed) plan()
    }
    document.addEventListener('visibilitychange', seen)
    void subscribe()
    return () => {
      over = true
      clearTimeout(timer)
      offMessage()
      offStatus()
      document.removeEventListener('visibilitychange', seen)
      api.send('fs.changes.unsubscribe', { vault_ids: [vaultId] }).catch(() => undefined)
    }
  }, [vaultId, sourceKey])
  return vaultId === null || told ? false : POLL_MS
}
