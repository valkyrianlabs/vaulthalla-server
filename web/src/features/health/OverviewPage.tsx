'use client'

import React from 'react'
import { useCan } from '@/lib/permissions'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { Attention } from '@/features/health/overview/Attention'
import { CheckRows } from '@/features/health/overview/CheckRows'
import { PinnedTrends } from '@/features/health/overview/PinnedTrends'
import { Silenced } from '@/features/health/overview/Silenced'
import { checkRows } from '@/features/health/overview/checks'
import { useHealth } from '@/features/health/state'

const NOTHING = checkRows({ overallStatus: 'unknown', errorCount: null, warningCount: null, checkedAt: null, attention: [], cards: [] }, { findings: [] })

export function OverviewPage() {
  const { rows, failed, unreachable, trends, trendsPending, lists, actions } = useHealth()
  const hasSync = useSyncSignal(state => state.any)
  const canCost = useCan({ superAdmin: true })
  return (
    <div className="space-y-7">
      <Attention />
      <CheckRows
        rows={rows ?? (failed || unreachable ? NOTHING : undefined)}
        hrefs={{ sync: hasSync ? '/sync' : null, cost: canCost ? '/cost' : null }}
        trends={trends}
        trendsPending={trendsPending}
        stale={unreachable}
      />
      <PinnedTrends trends={trends} pending={trendsPending} />
      <Silenced rows={lists?.silenced ?? []} actions={actions} />
    </div>
  )
}
