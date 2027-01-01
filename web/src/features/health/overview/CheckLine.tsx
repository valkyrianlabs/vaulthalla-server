'use client'

// A check as a row: its name, the worst there is to say about it, a figure, the last day of it and its state. Health's own, and a
// vault's. It is there from the first moment, with placeholders where its readings go, so nothing moves when they arrive.

import React from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Sparkline } from '@/components/ui/Sparkline'
import { StatusChip } from '@/components/ui/StatusChip'
import type { HealthState } from '@/components/ui/healthState'
import { ChevronRightIcon } from '@/components/ui/icons'
import { RollingText } from '@/components/ui/RollingText'
import { formatUnit } from '@/features/health/units'
import { DAY_SECONDS, sparkDomain, sparkPoints, type Trend } from '@/features/health/trends/series'

const Bone = ({ className }: { className?: string }) => <span aria-hidden className={cn('skeleton block', className)} />

export const trendLabel = (trend: Trend) => {
  const values = trend.points.map(p => p.v)
  const last = values[values.length - 1]
  return `${trend.label}, last 24 hours: ${formatUnit(last, trend.unit)}, between ${formatUnit(Math.min(...values), trend.unit)} and ${formatUnit(Math.max(...values), trend.unit)}`
}

export const DaySparkline = ({ trend, until, live, className, width = 132, height = 30 }: { trend: Trend; until: number; live?: boolean; className?: string; width?: number; height?: number }) => (
  <Sparkline points={sparkPoints(trend)} label={trendLabel(trend)} span={[until - DAY_SECONDS, until]} domain={sparkDomain(trend)} width={width} height={height} live={live} className={className} />
)

export interface LineRow {
  state: HealthState
  // In place of the state's own word, where that would claim more than is known.
  word?: string | null
  fact: string
  figure: string | null
}

// Columns where the list itself is wide enough for them: beside an open sidebar a window of 1024 pixels leaves 720, and the facts
// were squeezed to a few letters.
const GRID =
  'grid items-center gap-x-4 gap-y-1 px-2 sm:px-3 grid-cols-[2.5rem_minmax(0,1fr)_auto] @4xl:grid-cols-[2.5rem_6.5rem_minmax(0,1fr)_minmax(9rem,auto)_8.25rem_9.25rem_1rem]'

// `href`: where the row leads; `onOpen`: or what it opens beside the page, from its title. Neither: it only says what it says.
export const CheckLine = ({
  id,
  icon: Icon,
  name,
  row,
  href = null,
  onOpen,
  trend,
  stale,
}: {
  id: string
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>
  name: string
  // undefined: not known yet.
  row: LineRow | undefined
  href?: string | null
  onOpen?: (title: HTMLElement | null) => void
  // Its last day; 'pending' holds its place.
  trend: React.ReactNode
  stale: boolean
}) => {
  const wrong = row && (row.state === 'warning' || row.state === 'critical')
  const leads = href !== null || onOpen !== undefined
  return (
    <li data-testid="health-check" data-check={id} data-state={row?.state ?? 'loading'} className="border-b border-line last:border-b-0">
      <div className={cn(GRID, 'group relative min-h-[4.25rem] py-3', stale && 'opacity-70', leads && 'transition-colors hover:bg-surface-1')}>
        <span className="row-span-2 grid size-10 place-items-center self-start rounded-control border border-line bg-surface-1 @4xl:row-span-1 @4xl:self-center">
          <Icon aria-hidden className="size-[18px]" />
        </span>
        {href ? (
          <Link href={href} className="font-semibold text-fg after:absolute after:inset-0">
            {name}
          </Link>
        ) : onOpen ? (
          <button type="button" aria-haspopup="dialog" onClick={event => onOpen(event.currentTarget.querySelector('[data-finding-title]'))} className="text-left font-semibold text-fg after:absolute after:inset-0">
            <span data-finding-title>{name}</span>
          </button>
        ) : (
          <span className="font-semibold text-fg">{name}</span>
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
          {trend === 'pending' ? <Bone className="h-5 w-20 @4xl:w-[132px]" /> : trend}
        </span>
        <ChevronRightIcon aria-hidden className={cn('order-5 hidden size-4 text-fg-subtle transition-transform group-hover:translate-x-0.5 @4xl:block', !leads && '@4xl:invisible')} />
      </div>
    </li>
  )
}

// The list of them under its name.
export const CheckList = ({ id, title, busy, children }: { id: string; title: string; busy: boolean; children: React.ReactNode }) => (
  <section aria-labelledby={id} aria-busy={busy}>
    <div className="mb-1.5 flex items-baseline justify-between px-2 sm:px-3">
      <h2 id={id} className="text-[15px] font-semibold text-fg">
        {title}
      </h2>
      <span className="text-xs text-fg-subtle">Last 24 hours</span>
    </div>
    <ul className="@container border-t border-line">{children}</ul>
  </section>
)
