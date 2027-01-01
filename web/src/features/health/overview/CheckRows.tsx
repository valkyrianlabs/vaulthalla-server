'use client'

// One row per check.

import React from 'react'
import { cn } from '@/util/cn'
import { ArrowsRotateIcon, DatabaseIcon, FolderTreeIcon, HardDriveIcon, ListIcon, MicrochipIcon, SackDollarIcon } from '@/components/ui/icons'
import { CheckLine, CheckList, DaySparkline } from '@/features/health/overview/CheckLine'
import { CHECKS, type CheckId, type CheckRow } from '@/features/health/overview/checks'
import { useHealth } from '@/features/health/state'
import type { DayTrends, Trend } from '@/features/health/trends/series'

const ICON: Record<CheckId, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  runtime: MicrochipIcon,
  filesystem: FolderTreeIcon,
  storage: HardDriveIcon,
  database: DatabaseIcon,
  operations: ListIcon,
  sync: ArrowsRotateIcon,
  cost: SackDollarIcon,
}

// A sparkline that opens its metric large. It lies above the link of the row it stands in.
export const TrendButton = ({ trend, className, children }: { trend: Trend; className?: string; children: React.ReactNode }) => {
  const { explore } = useHealth()
  return (
    <button
      type="button"
      aria-haspopup="dialog"
      title={`Explore ${trend.label}`}
      onClick={() => explore(trend.key)}
      className={cn('relative z-10 -m-1.5 cursor-zoom-in rounded-control p-1.5 transition-colors hover:bg-surface-3', className)}>
      {children}
    </button>
  )
}

export const CheckRows = ({
  rows,
  hrefs,
  trends,
  trendsPending,
  stale,
  live,
}: {
  // undefined: not known yet.
  rows: CheckRow[] | undefined
  // Where a row leads; null where this account has no page for it.
  hrefs: Partial<Record<CheckId, string | null>>
  trends: DayTrends | undefined
  trendsPending: boolean
  stale: boolean
  live: boolean
}) => (
  <CheckList id="health-checks" title="Checks" busy={rows === undefined}>
    {CHECKS.map(def => {
      const found = def.trend ? trends?.series.get(def.trend) : undefined
      const trend = found && found.points.length > 1 ? found : undefined
      return (
        <CheckLine
          key={def.id}
          id={def.id}
          icon={ICON[def.id]}
          name={def.name}
          row={rows?.find(r => r.id === def.id)}
          href={def.id in hrefs ? hrefs[def.id] : def.href}
          stale={stale}
          trend={
            trend && trends ? (
              <TrendButton trend={trend}>
                <DaySparkline trend={trend} until={trends.until} live={live} className={cn('w-20 @4xl:w-[132px]', stale && 'text-fg-faint')} />
              </TrendButton>
            ) : def.trend && trendsPending ? (
              'pending'
            ) : null
          }
        />
      )
    })}
  </CheckList>
)
