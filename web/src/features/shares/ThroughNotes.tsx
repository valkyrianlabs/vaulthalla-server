'use client'

import React from 'react'
import { useWs, useWsMutation } from '@/lib/query'
import { formatBytes } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { InlineError } from '@/components/ui/State'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { perPeriod } from '@/features/share/quota'
import type { ThroughServer } from '@/features/shares/linkAddress'

// Said before somebody gives it something that its quota for links can't take.
export const RoomCheck = ({ node, server, bytes }: { node: string; server: string; bytes: number }) => {
  const quota = useWs('share.through.room', { node_id: node }, { staleTime: 25_000, retry: false }).data?.quota
  if (!quota || bytes <= quota.left) return null
  const of = `${formatBytes(quota.volume)} ${perPeriod(quota.period)}`
  return (
    <p role="status" data-testid="room-check" className="flex items-start gap-1.5 text-xs text-warn">
      <TriangleExclamationIcon className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        {bytes > quota.volume ?
          `Nobody can download this through ${server}: it is ${formatBytes(bytes)}, and the quota there is ${of}. Whoever runs it can raise that.`
        : `${server} has ${formatBytes(quota.left)} of ${of} left for links now, and this is ${formatBytes(bytes)}. Downloads are refused there until there is room again.`}
      </span>
    </p>
  )
}

// Linked servers that can't be picked, for whoever can do something about it.
export const Fixes = ({ servers }: { servers: ThroughServer[] }) => {
  const allow = useWsMutation('peer.proxy.set', {
    toPayload: (peer: number) => ({ peer: String(peer), allow: true }),
    invalidates: ['share.through.options', 'peer.list'],
  })
  return (
    <ul className="mt-1 space-y-1">
      {servers.map(s => (
        <li key={s.node_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-control border border-line bg-surface-1 px-3 py-1.5 text-xs text-fg-muted">
          <span className="min-w-0 flex-1">{s.message}</span>
          <Button size="sm" loading={allow.isPending && allow.variables === s.peer} onClick={() => allow.mutate(s.peer!)}>
            Allow it
          </Button>
        </li>
      ))}
      <li>
        <InlineError error={allow.error} />
      </li>
    </ul>
  )
}
