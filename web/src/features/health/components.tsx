'use client'

// What the page of every part of the server's health is made of: a few figures with a trend each, the findings, and everything
// else behind disclosures that say what is in them. States come only from the server (see model.ts).

import React, { useEffect, useId, useState } from 'react'
import dynamic from 'next/dynamic'
import type { UseQueryResult } from '@tanstack/react-query'
import { cn } from '@/util/cn'
import { Badge } from '@/components/ui/Badge'
import { Fold } from '@/components/ui/Fold'
import { Sparkline } from '@/components/ui/Sparkline'
import { ErrorState, Skeleton } from '@/components/ui/State'
import { StatusChip } from '@/components/ui/StatusChip'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { ChevronRightIcon } from '@/components/ui/icons'
import { formatTime, titleCase } from '@/lib/format'
import { formatUnit } from '@/features/health/units'
import { momentText } from '@/features/health/findings/when'
import { useHash } from '@/features/health/hooks'
import { statusMark } from '@/features/health/model'
import { Attention } from '@/features/health/overview/Attention'
import { trendLabel } from '@/features/health/overview/CheckRows'
import { Why } from '@/features/health/overview/Why'
import { RollingText } from '@/components/ui/RollingText'
import { figureNow, onPage, pageAt, type FigureDef } from '@/features/health/pages'
import { obj, type Raw } from '@/features/health/read'
import { useHealth } from '@/features/health/state'
import { DAY_SECONDS, sparkDomain, sparkPoints } from '@/features/health/trends/series'

const Silenced = dynamic(() => import('@/features/health/overview/Silenced'), { ssr: false })

const MISSING = 'Not measured'

// One figure: its name, its value with a unit, the time it stands for, and the last day of it. The whole tile opens the trend.
const Tile = ({ label, value, hint, window, onOpen, children }: { label: string; value: string | null; hint?: string | null; window: string; onOpen?: () => void; children?: React.ReactNode }) => (
  <li
    data-testid="health-figure"
    className={cn('group relative flex min-w-0 flex-col px-3 py-4 transition-colors max-lg:nth-[2n]:border-l lg:not-first:border-l border-line max-lg:nth-[n+3]:border-t max-lg:odd:last:col-span-2 sm:px-4', onOpen && 'hover:bg-surface-1')}>
    <h3 className="text-sm text-fg-muted">
      {onOpen ? (
        <button type="button" aria-haspopup="dialog" onClick={onOpen} className="cursor-zoom-in text-left after:absolute after:inset-0">
          {label}
        </button>
      ) : (
        label
      )}
    </h3>
    <p className="mt-1 flex min-h-8 flex-wrap items-baseline gap-x-2">
      {value === null ? null : <RollingText text={value} className="text-2xl font-semibold tracking-tight text-fg" />}
      {value !== null && hint ? <span className="text-sm text-fg-muted">{hint}</span> : null}
    </p>
    <p className="mt-0.5 text-xs text-fg-subtle">{window}</p>
    <div className="mt-auto pt-3">{children}</div>
  </li>
)

// As high as the tile that takes its place: a name, a value, its time and the line.
const FigurePlace = () => (
  <li className="px-3 py-4 sm:px-4" aria-hidden>
    <Skeleton className="h-5 w-24" />
    <Skeleton className="mt-1 h-8 w-20" />
    <Skeleton className="mt-0.5 h-4 w-12" />
    <Skeleton className="mt-3 h-10 w-full" />
  </li>
)

const Figure = ({ def }: { def: FigureDef }) => {
  const { live, overview, trends, trendsPending, explore } = useHealth()
  const found = trends?.series.get(def.series)
  const trend = found && found.points.length > 1 ? found : undefined
  const last = trend?.points[trend.points.length - 1]
  if (!overview.data || (!def.now && trendsPending))
    return <FigurePlace />
  const reading = figureNow(def, overview.data)
  const limit = def.hint ? figureNow({ ...def, now: { ...def.hint, unit: '', window: '' } }, overview.data) : null
  const [value, window] =
    def.now ? (reading === null ? [null, def.missing ?? MISSING] : [formatUnit(reading, def.now.unit), def.now.window])
    : last && trend ? [formatUnit(last.v, trend.unit), `at ${momentText(last.t)}`]
    : [null, MISSING]
  return (
    <Tile label={def.label} value={value} hint={limit === null ? null : def.hint?.text(limit)} window={window} onOpen={trend && (() => explore(trend.key))}>
      {trend && trends ? (
        <Sparkline
          points={sparkPoints(trend)}
          label={trendLabel(trend)}
          span={[trends.until - DAY_SECONDS, trends.until]}
          domain={sparkDomain(trend)}
          width={260}
          height={40}
          stretch
          live={live}
          className="h-10 w-full"
        />
      ) : trendsPending ? (
        <Skeleton className="h-10 w-full" />
      ) : null}
    </Tile>
  )
}

const COLUMNS: Record<number, string> = { 3: 'lg:grid-cols-3', 4: 'lg:grid-cols-4' }

// What the page will be, until it is known whether something needs somebody and stands above all of it: nothing here can be pressed
// yet, so nothing moves away from under a pointer.
const Places = ({ figures }: { figures: number }) => (
  <div className="space-y-7" aria-hidden data-testid="health-places">
    <div>
      <div className="mb-1.5 flex h-[22.5px] items-center px-2 sm:px-3">
        <Skeleton className="w-20" />
      </div>
      <ul className={cn('grid grid-cols-2 border-y border-line', COLUMNS[figures])}>
        {Array.from({ length: figures }, (_, i) => (
          <FigurePlace key={i} />
        ))}
      </ul>
    </div>
    <div>
      <div className="mb-1.5 flex h-[22.5px] items-center px-2 sm:px-3">
        <Skeleton className="w-16" />
      </div>
      <div className="border-t border-line">
        {Array.from({ length: 4 }, (_, i) => (
          <div key={i} className="flex h-14 items-center border-b border-line px-2 sm:px-3">
            <Skeleton className="w-56 max-w-full" />
          </div>
        ))}
      </div>
    </div>
  </div>
)

// The page around its disclosures: what needs somebody, the figures, the rest. `before`: something to answer first. `first`: a
// figure that has no trend.
export const PartPage = ({ href, before, first, children }: { href: string; before?: React.ReactNode; first?: React.ReactNode; children: React.ReactNode }) => {
  const page = pageAt(href)!
  const { known, lists, health, actions, unreachable } = useHealth()
  const cards = new Map((health?.catalog ?? []).map(c => [c.class, c.card_id]))
  const silenced = (lists?.silenced ?? []).filter(s => onPage(page, { class: s.class, card_id: cards.get(s.class) ?? s.class.split('.').slice(0, 2).join('.') }))
  if (!known) return <Places figures={page.figures.length + (first ? 1 : 0)} />
  return (
    <div className="space-y-7" data-testid="health-page" data-page={href.split('/').pop()}>
      {before}
      <Attention page={page} detail={Why} />
      <section aria-labelledby="health-figures" className={unreachable ? 'opacity-70' : undefined}>
        <div className="mb-1.5 flex items-baseline justify-between px-2 sm:px-3">
          <h2 id="health-figures" className="text-[15px] font-semibold text-fg">
            Readings
          </h2>
          <span className="text-xs text-fg-subtle">Lines show the last 24 hours</span>
        </div>
        <ul className={cn('grid grid-cols-2 border-y border-line', COLUMNS[page.figures.length + (first ? 1 : 0)])}>
          {first}
          {page.figures.map(def => (
            <Figure key={def.series} def={def} />
          ))}
        </ul>
      </section>
      <section aria-labelledby="health-more">
        <h2 id="health-more" className="mb-1.5 px-2 text-[15px] font-semibold text-fg sm:px-3">
          In detail
        </h2>
        <div className="border-t border-line">{children}</div>
      </section>
      {silenced.length ? <Silenced rows={silenced} actions={actions} /> : null}
    </div>
  )
}

export { Tile }

// A section that is folded until somebody wants it: it says what is in it and how much, and asks the server only once it is open.
// A link to its id opens it, and so does one to something in it (`<id>-…`).
export const Disclosure = ({ id, title, summary, open: wanted = false, children }: { id?: string; title: string; summary?: string | null; open?: boolean; children: React.ReactNode }) => {
  const own = useId()
  const hash = useHash()
  const [chosen, setChosen] = useState<boolean | null>(null)
  const linked = id !== undefined && (hash === id || hash.startsWith(`${id}-`))
  // Following the link again opens it again.
  useEffect(() => {
    if (linked) setChosen(true)
  }, [linked, hash])
  const open = chosen ?? (linked || wanted)
  return (
    <section id={id} data-testid="health-disclosure" data-open={open} className="scroll-mt-32 border-b border-line">
      <h3>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={own}
          onClick={() => setChosen(!open)}
          className="flex min-h-14 w-full items-center gap-3 px-2 py-2.5 text-left transition-colors hover:bg-surface-1 sm:px-3">
          <ChevronRightIcon aria-hidden className={cn('size-3.5 shrink-0 text-fg-subtle transition-transform', open && 'rotate-90')} />
          <span className="flex min-w-0 flex-1 flex-col gap-x-6 sm:flex-row sm:items-baseline sm:justify-between">
            <span className="font-medium text-fg">{title}</span>
            {summary ? (
              <span className="text-sm text-fg-muted">
                <RollingText text={summary} />
              </span>
            ) : null}
          </span>
        </button>
      </h3>
      <Fold id={own} open={open} className="px-2 pt-1 pb-6 sm:px-3 sm:pl-[2.375rem]">
        {children}
      </Fold>
    </section>
  )
}

export const DetailSkeleton = () => (
  <div className="space-y-2.5" aria-hidden>
    {Array.from({ length: 4 }, (_, i) => (
      <Skeleton key={i} className="h-6" />
    ))}
  </div>
)

// Any stats.* read.
export interface Answer extends Pick<UseQueryResult, 'isPending' | 'isError' | 'error' | 'dataUpdatedAt'> {
  data: { stats: unknown } | undefined
  refetch: () => unknown
}

// The answer behind an open disclosure, and how fresh it is.
export const Detail = ({ query, children }: { query: Answer; children: (stats: Raw) => React.ReactNode }) => {
  if (query.isPending) return <DetailSkeleton />
  if (query.data === undefined) return <ErrorState error={query.error} onRetry={() => void query.refetch()} className="py-6" />
  return (
    <>
      {children(obj(query.data.stats))}
      <p className="mt-4 text-xs text-fg-subtle tabular">
        {query.isError ? 'Not up to date, last read at ' : 'Read at '}
        {formatTime(query.dataUpdatedAt)}
      </p>
    </>
  )
}

// A raw status word of a detail payload with its mark; `word` where the page knows a better one.
export const Status = ({ value, word }: { value: string | null | undefined; word?: string }) => {
  const mark = statusMark(value)
  if ('state' in mark) return <StatusChip state={mark.state} />
  return <Badge tone={mark.tone}>{word ?? titleCase(mark.word)}</Badge>
}

// A yes/no fact the server reported (a service running, a part ready). null is "not measured". `neutral`: a choice somebody made
// (a feature switched off), so "no" is nothing bad.
export const Fact = ({
  value,
  yes = 'Ready',
  no = 'Not ready',
  neutral = false,
}: {
  value: boolean | null | undefined
  yes?: string
  no?: string
  neutral?: boolean
}) => {
  if (value === null || value === undefined) return <span className="text-fg-faint">not measured</span>
  return (
    <span className="inline-flex items-baseline gap-1.5 text-fg">
      {neutral ? null : <StatusIcon tone={value ? 'ok' : 'danger'} className="self-center" />}
      {value ? yes : no}
    </span>
  )
}

export interface Reading {
  label: string
  value: React.ReactNode
  // The time or the circumstances it stands for: "since the server started".
  note?: string | null
}

// Plain readings, a line each, in as many columns as fit. An unknown one says so.
export const Readings = ({ items, className }: { items: Reading[]; className?: string }) => (
  <dl className={cn('grid gap-x-10 sm:grid-cols-2 xl:grid-cols-3', className)}>
    {items.map(item => (
      <div key={item.label} className="flex items-baseline justify-between gap-4 border-b border-line/60 py-2 text-sm">
        <dt className="min-w-0 text-fg-muted">
          {item.label}
          {item.note ? <span className="block text-xs text-fg-subtle">{item.note}</span> : null}
        </dt>
        <dd className="max-w-[65%] shrink-0 text-right font-medium break-words text-fg tabular">{item.value ?? <span className="font-normal text-fg-faint">not measured</span>}</dd>
      </div>
    ))}
  </dl>
)

export const SubHeading = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <h4 className={cn('mb-1.5 text-sm font-medium text-fg', className)}>{children}</h4>
)
