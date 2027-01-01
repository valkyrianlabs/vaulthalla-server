'use client'

import React, { Suspense, lazy } from 'react'
import dynamic from 'next/dynamic'
import { useCan } from '@/lib/permissions'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { Attention } from '@/features/health/overview/Attention'
import { CheckRows } from '@/features/health/overview/CheckRows'
import { PinsBones } from '@/features/health/overview/PinsBones'
import { checkRows } from '@/features/health/overview/checks'
import { useHealth } from '@/features/health/state'

// React's own lazy, because the placeholder has to know how many pins there are. Nothing here is rendered on the server.
const PinnedTrends = lazy(() => import('@/features/health/overview/PinnedTrends'))
const Silenced = dynamic(() => import('@/features/health/overview/Silenced'), { ssr: false })

const NO_LINKS = { sync: null, cost: null }
const NOTHING = checkRows({ overallStatus: 'unknown', errorCount: null, warningCount: null, checkedAt: null, attention: [], cards: [] }, { findings: [] })

export function OverviewPage() {
  const { live, known, rows, failed, unreachable, trends, trendsPending, lists, actions } = useHealth()
  const hasSync = useSyncSignal(state => state.any)
  const canCost = useCan({ superAdmin: true })
  // The places of it all, until it is known whether something needs somebody and stands above.
  if (!known)
    return (
      <div key="places" className="space-y-7">
        <CheckRows rows={undefined} hrefs={NO_LINKS} trends={undefined} trendsPending stale={false} live={false} />
        <PinsBones />
      </div>
    )
  return (
    <div key="page" className="space-y-7">
      <Attention />
      <CheckRows
        rows={rows ?? (failed || unreachable ? NOTHING : undefined)}
        hrefs={{ sync: hasSync ? '/sync' : null, cost: canCost ? '/cost' : null }}
        trends={trends}
        trendsPending={trendsPending}
        stale={unreachable}
        live={live}
      />
      <Suspense fallback={<PinsBones />}>
        <PinnedTrends trends={trends} pending={trendsPending} />
      </Suspense>
      {lists?.silenced.length ? <Silenced rows={lists.silenced} actions={actions} /> : null}
    </div>
  )
}
