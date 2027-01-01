'use client'

// One row per check. A row is there from the first moment, with placeholders where its readings go, so nothing moves when they
// arrive.

import React from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Sparkline } from '@/components/ui/Sparkline'
import { StatusChip } from '@/components/ui/StatusChip'
import { ArrowsRotateIcon, ChevronRightIcon, DatabaseIcon, FolderTreeIcon, HardDriveIcon, ListIcon, MicrochipIcon, SackDollarIcon } from '@/components/ui/icons'
import { formatUnit } from '@/features/health/units'
import { CHECKS, type CheckId, type CheckRow } from '@/features/health/overview/checks'
import { useHealth } from '@/features/health/state'
import { RollingText } from '@/components/ui/RollingText'
import { DAY_SECONDS, sparkDomain, sparkPoints, type DayTrends, type Trend } from '@/features/health/trends/series'

const ICON: Record<CheckId, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  runtime: MicrochipIcon,
  filesystem: FolderTreeIcon,
  storage: HardDriveIcon,
  database: DatabaseIcon,
  operations: ListIcon,
  sync: ArrowsRotateIcon,
  cost: SackDollarIcon,
}

const Bone = ({ className }: { className?: string }) => <span aria-hidden className={cn('skeleton block', className)} />

export const trendLabel = (trend: Trend) => {
  const values = trend.points.map(p => p.v)
  const last = values[values.length - 1]
  return `${trend.label}, last 24 hours: ${formatUnit(last, trend.unit)}, between ${formatUnit(Math.min(...values), trend.unit)} and ${formatUnit(Math.max(...values), trend.unit)}`
}

export const DaySparkline = ({ trend, until, live, className, width = 132, height = 30 }: { trend: Trend; until: number; live?: boolean; className?: string; width?: number; height?: number }) => (
  <Sparkline points={sparkPoints(trend)} label={trendLabel(trend)} span={[until - DAY_SECONDS, until]} domain={sparkDomain(trend)} width={width} height={height} live={live} className={className} />
)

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

// Columns where the list itself is wide enough for them: beside an open sidebar a window of 1024 pixels leaves 720, and the facts
// were squeezed to a few letters.
const GRID =
  'grid items-center gap-x-4 gap-y-1 px-2 sm:px-3 grid-cols-[2.5rem_minmax(0,1fr)_auto] @4xl:grid-cols-[2.5rem_6.5rem_minmax(0,1fr)_minmax(9rem,auto)_8.25rem_9.25rem_1rem]'

const Row = ({
  id,
  row,
  trends,
  trendsPending,
  href,
  stale,
  live,
}: {
  id: CheckId
  row: CheckRow | undefined
  trends: DayTrends | undefined
  trendsPending: boolean
  href: string | null
  stale: boolean
  live: boolean
}) => {
  const def = CHECKS.find(c => c.id === id)!
  const Icon = ICON[id]
  const found = def.trend ? trends?.series.get(def.trend) : undefined
  const trend = found && found.points.length > 1 ? found : undefined
  const wrong = row && (row.state === 'warning' || row.state === 'critical')
  const body = (
    <>
      <span className="row-span-2 grid size-10 place-items-center self-start rounded-control border border-line bg-surface-1 @4xl:row-span-1 @4xl:self-center">
        <Icon aria-hidden className="size-[18px]" />
      </span>
      {href ? (
        <Link href={href} className="font-semibold text-fg after:absolute after:inset-0">
          {def.name}
        </Link>
      ) : (
        <span className="font-semibold text-fg">{def.name}</span>
      )}
      <span className="justify-self-end @4xl:order-4 @4xl:justify-self-start">
        {row ? <StatusChip key={row.state} state={row.state} word={row.word} className="animate-pop-in" /> : <Bone className="h-6 w-20 rounded-full" />}
      </span>
      <span className={cn('col-span-1 text-sm @4xl:order-1 @4xl:line-clamp-2', wrong ? 'text-fg' : 'text-fg-muted')} data-testid="check-fact">
        {row ? <RollingText text={row.fact} /> : <Bone className="h-4 w-48 max-w-full" />}
      </span>
      <span className="col-start-2 text-xs text-fg-subtle @4xl:order-2 @4xl:col-start-auto @4xl:text-right @4xl:text-sm @4xl:whitespace-nowrap" data-testid="check-figure">
        {row ? row.figure && <RollingText text={row.figure} /> : <Bone className="ml-auto hidden h-4 w-24 @4xl:block" />}
      </span>
      <span className="col-start-3 row-span-2 row-start-2 flex h-[30px] items-center justify-self-end @4xl:order-3 @4xl:col-start-auto @4xl:row-span-1 @4xl:row-start-auto @4xl:justify-self-start">
        {trend && trends ? (
          <TrendButton trend={trend}>
            <DaySparkline trend={trend} until={trends.until} live={live} className={cn('w-20 @4xl:w-[132px]', stale && 'text-fg-faint')} />
          </TrendButton>
        ) : def.trend && trendsPending ? (
          <Bone className="h-5 w-20 @4xl:w-[132px]" />
        ) : null}
      </span>
      <ChevronRightIcon aria-hidden className={cn('order-5 hidden size-4 text-fg-subtle transition-transform group-hover:translate-x-0.5 @4xl:block', !href && '@4xl:invisible')} />
    </>
  )
  const box = cn(GRID, 'min-h-[4.25rem] py-3', stale && 'opacity-70')
  return (
    <li data-testid="health-check" data-check={id} data-state={row?.state ?? 'loading'} className="border-b border-line last:border-b-0">
      <div className={cn(box, 'group relative', href && 'transition-colors hover:bg-surface-1')}>{body}</div>
    </li>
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
  <section aria-labelledby="health-checks" aria-busy={rows === undefined}>
    <div className="mb-1.5 flex items-baseline justify-between px-2 sm:px-3">
      <h2 id="health-checks" className="text-[15px] font-semibold text-fg">
        Checks
      </h2>
      <span className="text-xs text-fg-subtle">Last 24 hours</span>
    </div>
    <ul className="@container border-t border-line">
      {CHECKS.map(def => (
        <Row
          key={def.id}
          id={def.id}
          row={rows?.find(r => r.id === def.id)}
          trends={trends}
          trendsPending={trendsPending}
          href={def.id in hrefs ? (hrefs[def.id] ?? null) : def.href}
          stale={stale}
          live={live}
        />
      ))}
    </ul>
  </section>
)
