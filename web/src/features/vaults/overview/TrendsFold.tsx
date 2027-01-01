'use client'

import React, { useEffect, useState } from 'react'
import dynamic from 'next/dynamic'
import { cn } from '@/util/cn'
import { Fold } from '@/components/ui/Fold'
import { ChevronRightIcon } from '@/components/ui/icons'
import { useHash } from '@/features/health/pageHooks'
import type { VaultDetail } from '@/features/vaults/model'
import { ChartPlaces } from '@/features/vaults/overview/ChartPlaces'

const VaultTrends = dynamic(() => import('@/features/vaults/overview/VaultTrends'), { ssr: false, loading: () => <ChartPlaces /> })

// Whether somebody wants the trends unfolded on a vault's page, kept in this browser.
const MEMORY = 'vaulthalla-ui-vault-trends'
const remembered = () => {
  try {
    return localStorage.getItem(MEMORY) === 'open'
  } catch {
    return false
  }
}
const remember = (open: boolean) => {
  try {
    if (open) localStorage.setItem(MEMORY, 'open')
    else localStorage.removeItem(MEMORY)
  } catch {
    // Then it is folded the next time.
  }
}

// A link to #trends opens it, too.
export const TrendsFold = ({ vault }: { vault: VaultDetail }) => {
  const linked = useHash() === 'trends'
  const [open, setOpen] = useState(() => linked || remembered())
  useEffect(() => {
    if (!linked) return
    setOpen(true)
    document.getElementById('trends')?.scrollIntoView({ block: 'start', behavior: 'instant' })
  }, [linked])
  return (
    <section id="trends" data-testid="vault-trends" data-open={open} className="scroll-mt-20 border-y border-line">
      <h2>
        <button
          type="button"
          aria-expanded={open}
          aria-controls="vault-trends-body"
          onClick={() => {
            setOpen(!open)
            remember(!open)
          }}
          className="flex min-h-14 w-full items-center gap-3 px-2 py-2.5 text-left transition-colors hover:bg-surface-1 sm:px-3">
          <ChevronRightIcon aria-hidden className={cn('size-3.5 shrink-0 text-fg-subtle transition-transform', open && 'rotate-90')} />
          <span className="flex min-w-0 flex-1 flex-col gap-x-6 sm:flex-row sm:items-baseline sm:justify-between">
            <span className="text-[15px] font-semibold text-fg">Trends</span>
            <span className="text-sm text-fg-muted">24 hours, 7 days or 30 days</span>
          </span>
        </button>
      </h2>
      <Fold id="vault-trends-body" open={open} className="px-2 pt-1 pb-6 sm:px-3">
        <VaultTrends vault={vault} />
      </Fold>
    </section>
  )
}
