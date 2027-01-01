'use client'

import React from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { buttonVariants } from '@/components/ui/Button'
import { ArrowRightArrowLeftIcon } from '@/components/ui/icons'
import { CountMark } from '@/components/ui/CountMark'
import { useSyncConflictCount } from '@/features/syncConflicts/summary'

// Top-bar "Sync conflicts" button with the open count (capped "9+"). Renders nothing while the count is 0, on errors
// and for accounts that can't resolve anything (core counts only vaults with vault.sync.action.resolve_conflicts).
export const SyncConflictsButton = () => {
  const count = useSyncConflictCount()
  if (count <= 0) return null
  const label = `${count} sync conflict${count === 1 ? '' : 's'} need${count === 1 ? 's' : ''} a decision`
  return (
    <Link
      href="/sync-conflicts"
      aria-label={label}
      title={label}
      data-testid="sync-conflicts-button"
      className={cn(buttonVariants({ variant: 'ghost', size: 'sm' }), 'h-9 gap-1.5 px-2')}>
      <ArrowRightArrowLeftIcon aria-hidden />
      <CountMark tone="warn" count={count} />
    </Link>
  )
}
