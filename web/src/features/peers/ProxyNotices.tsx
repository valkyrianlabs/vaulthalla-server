'use client'

import { useEffect } from 'react'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { notify } from '@/components/ui/Toast'
import { formatBytes } from '@/lib/format'
import { perPeriod } from '@/features/share/quota'

type Quota = { volume: number; left: number; period: string } & (
  | { kind: 'filling' | 'full' }
  | { kind: 'refused'; server: string; upload: boolean; needs: number; reference: string }
)

const tellQuota = (q: Quota) => {
  const of = `${formatBytes(q.left)} of ${formatBytes(q.volume)} ${perPeriod(q.period)}`
  if (q.kind === 'refused')
    notify.error(`${q.upload ? 'An upload' : 'A download'} through this server was refused. It needs ${formatBytes(q.needs)} for a link of ${q.server}, and the share quota has ${of} left. Reference: ${q.reference}.`)
  else if (q.kind === 'full') notify.info('The share quota is used up', 'Nothing more starts for links of linked servers until there is room again. See Settings, Sharing.')
  else notify.info('The share quota is four fifths used up', `${of} left. See Settings, Sharing.`)
}

// Tells super admins, wherever they are in the console, that a linked server waits for an answer (Proxy Mirror), and what became of the
// quota for what this server hands out.
export const ProxyNotices = () => {
  useEffect(
    () =>
      api.onMessage(message => {
        if (message.command === 'share.quota.noticed') {
          tellQuota(message.data as Quota)
          return void invalidate('peer.proxy.list')
        }
        if (message.command !== 'peer.proxy.asked') return
        const { name, asks } = message.data as { name: string; asks: ('serve' | 'allow')[] }
        notify.info(asks.includes('allow') ? `${name} offers to hand out this server’s links` : `${name} asks this server to hand out its links`, 'Answer it under Linked servers.')
        void invalidate('peer.list', 'share.through.options')
      }),
    [],
  )
  return null
}
