'use client'

import React from 'react'
import { usePageVisible } from '@/features/health/pageHooks'

// The page's one loop in the text: these readings are being kept up to date right now.
export const LiveMarker = ({ live, note }: { live: boolean; note: string | null }) => {
  const visible = usePageVisible()
  if (!live && !note) return null
  return (
    <span className="inline-flex items-center gap-2" data-testid="health-live" data-live={live}>
      {live ? (
        <span aria-hidden className="relative size-1.5 rounded-full bg-ok">
          {visible ? <span className="absolute -inset-1 animate-live rounded-full border border-ok opacity-0" /> : null}
        </span>
      ) : null}
      {live ? 'Live' : note}
    </span>
  )
}
