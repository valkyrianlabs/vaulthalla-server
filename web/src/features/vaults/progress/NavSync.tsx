'use client'

import React, { useEffect } from 'react'
import { ArrowsRotateIcon } from '@/components/ui/icons'
import { cn } from '@/util/cn'
import { isAway } from '@/lib/ws/errors'
import { rememberSync, useSyncSignal } from '@/components/shell/syncSignal'
import { useSession } from '@/lib/session'
import { useProgress } from '@/features/vaults/progress/push'
import { signText, syncSign, type ProgressAnswer } from '@/features/vaults/progress/model'

// How often it is asked for the sign alone, while the server doesn't push.
const POLL_MS = 60_000

const signal = (data: ProgressAnswer) => {
  const sign = syncSign(data)
  return { any: data.vaults.length > 0, sign: sign && { ...sign, text: signText(sign) } }
}

// Follows the syncs for as long as the console is open and says what the sidebar's Sync entry shows. No sign without a
// connection: what is on hand is old then.
export const NavSync = () => {
  const { query, live } = useProgress(POLL_MS, signal)
  const user = useSession(s => s.user?.id)
  const any = query.data?.any ?? (query.isError && !isAway(query.error) ? false : null)
  const sign = live ? (query.data?.sign ?? null) : null
  useEffect(() => useSyncSignal.setState({ any, sign }), [any, sign])
  useEffect(() => void (any !== null && rememberSync(user, any)), [any, user])
  useEffect(() => () => useSyncSignal.setState({ any: null, sign: null }), [])
  return null
}

// A gap around the sign, so it reads against the icon.
const GAP = {
  moving: '[mask-image:radial-gradient(circle_at_calc(100%-1.5px)_calc(100%-1.5px),transparent_5.5px,black_6px)]',
  trouble: '[mask-image:radial-gradient(circle_at_100%_100%,transparent_7px,black_7.5px)]',
}

// The entry's icon with its sign: a dot while files are on their way, an exclamation mark when one failed or nothing
// moves any more. Two shapes, so neither is told by colour alone; the words are in the link's text.
export const SyncIcon = ({ className }: { className?: string }) => {
  const kind = useSyncSignal(state => state.sign?.kind)
  return (
    <span className="relative shrink-0">
      <ArrowsRotateIcon aria-hidden className={cn(className, kind && GAP[kind])} />
      {kind === 'moving' ? <span data-testid="nav-sign" className="absolute -right-0.5 -bottom-0.5 size-[7px] rounded-full bg-accent" /> : null}
      {kind === 'trouble' ? (
        <svg aria-hidden data-testid="nav-sign" viewBox="0 0 12 12" className="absolute -right-1.5 -bottom-1.5 !size-3 text-warn">
          <circle cx="6" cy="6" r="6" fill="currentColor" />
          <path d="M6 2.9v3.4M6 8.9v.1" className="stroke-bg" strokeWidth="1.7" strokeLinecap="round" />
        </svg>
      ) : null}
    </span>
  )
}
