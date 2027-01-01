'use client'

import React from 'react'
import type { SyncHealthStats } from '@/features/vaults/overview/types'
import { statusReasons } from '@/features/vaults/sync/status'

export default function StatusReasons({ stats }: { stats: SyncHealthStats }) {
  const reasons = statusReasons(stats)
  if (!reasons.length) return null
  return (
    <ul className="mt-4 animate-fade-in space-y-1 border-t border-line/60 pt-3 text-sm text-fg-muted" data-testid="sync-status-reasons">
      {reasons.map(reason => (
        <li key={reason} className="break-words">
          {reason}
        </li>
      ))}
    </ul>
  )
}
