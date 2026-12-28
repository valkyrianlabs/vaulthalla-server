'use client'

import { useEffect } from 'react'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { notify } from '@/components/ui/Toast'

// Tells super admins, wherever they are in the console, that a linked server waits for an answer (Proxy Mirror).
export const ProxyNotices = () => {
  useEffect(
    () =>
      api.onMessage(message => {
        if (message.command !== 'peer.proxy.asked') return
        const { name, asks } = message.data as { name: string; asks: ('serve' | 'allow')[] }
        notify.info(asks.includes('allow') ? `${name} offers to hand out this server’s links` : `${name} asks this server to hand out its links`, 'Answer it under Linked servers.')
        void invalidate('peer.list', 'share.through.options')
      }),
    [],
  )
  return null
}
