'use client'

import React, { useEffect, useState } from 'react'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useWs } from '@/lib/query'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { TriangleExclamationIcon, XmarkIcon } from '@/components/ui/icons'
import { alarmKey, alarmText, isPressing, waitingText } from '@/models/outside'

// How often it is asked whether somebody changed something in a bucket.
const POLL_MS = 60_000

// Loaded once the server says it has the list: the number on the sidebar's Sync entry, and a banner on every page while a
// large change waits, or one whose kept versions have an end. The Sync page has all of it itself.
export const OutsideWatch = () => {
  const list = useWs('sync.outside.list', {}, { retry: false, refetchInterval: POLL_MS })
  const pathname = usePathname() ?? ''
  const [hidden, setHidden] = useState('')
  const events = list.data?.events ?? []
  const count = events.length
  useEffect(() => useSyncSignal.setState({ waiting: count ? { count, text: waitingText(count) } : null }), [count])
  useEffect(() => () => useSyncSignal.setState({ waiting: null }), [])

  const pressing = events.filter(isPressing)
  const key = alarmKey(pressing)
  if (!pressing.length || !list.data || hidden === key || pathname === '/sync') return null
  return (
    <div role="status" data-testid="outside-alarm" className="mb-5 flex items-start gap-3 rounded-card border border-warn-line bg-warn-soft px-4 py-3 text-sm">
      <TriangleExclamationIcon className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0 flex-1 text-fg-muted">
        <p className="font-medium text-fg">{alarmText(pressing, list.data.now)}</p>
        <p className="mt-1">
          <Link href="/sync" className="text-accent-text underline-offset-2 hover:underline">
            Decide which versions stay
          </Link>
        </p>
      </div>
      <button type="button" onClick={() => setHidden(key)} aria-label="Hide this until something changes" className="rounded p-1 text-fg-subtle hover:bg-surface-3 hover:text-fg">
        <XmarkIcon className="size-3.5" aria-hidden />
      </button>
    </div>
  )
}
