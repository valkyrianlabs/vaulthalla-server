'use client'

// One metric, large: its last value, a range, a crosshair with exact values, when findings about it opened and cleared, what is
// missing, a second metric on a chart of its own under the same crosshair, and its pin. A chunk of its own, loaded when it opens.

import React, { useMemo, useState } from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { cn } from '@/util/cn'
import { useHelloCapability } from '@/lib/hello'
import { formatDateTime } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Select } from '@/components/ui/Field'
import { IconButton } from '@/components/ui/IconButton'
import { Skeleton } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { ChevronRightIcon, CircleInfoIcon, PinIcon, XmarkIcon } from '@/components/ui/icons'
import { TimeSeriesChart, type Geometry } from '@/features/health/charts'
import { formatExact, formatUnit } from '@/features/health/units'
import { whyOf } from '@/features/health/findings/evidence'
import { momentText } from '@/features/health/findings/when'
import { useTrends } from '@/features/health/hooks'
import { PIN_LIMIT } from '@/features/health/overview/pins'
import { RollingText } from '@/features/health/overview/RollingText'
import { usePins } from '@/features/health/overview/usePins'
import { useHealth } from '@/features/health/state'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { RANGES, type Explored } from '@/features/health/trends/address'
import { reachOf } from '@/features/health/trends/band'
import { Band, MomentMark, Moments, OpenSpans } from '@/features/health/trends/marks'
import { grouped, historyOf, runHref, type History, type Known, type Moment } from '@/features/health/trends/moments'
import { groupOf, groupTrends } from '@/features/health/trends/find'
import { readingOf, type DayTrends, type Trend } from '@/features/health/trends/series'
import { coverageOf, summaryOf } from '@/features/health/trends/time'

const EVENTS = 'health.events.list'
const NO_CARDS = new Map<string, string>()

// What happened in the window (capability health.evidence). The server writes each call into the audit trail, so it is asked once
// per range and never again on its own. Read loosely: a console built before the contract had it can ask as well.
const useEvents = (hours: number, until: number | undefined) => {
  const capable = useHelloCapability('health.evidence')
  return useQuery({
    queryKey: [EVENTS, hours],
    // No signal: an answer nobody waits for any more is still the one the next look uses.
    queryFn: () => (api.send as unknown as (command: string, payload: unknown) => Promise<unknown>)(EVENTS, { since: until! - hours * 3600, until: until! + 1, limit: 500 }),
    enabled: capable && until !== undefined,
    staleTime: 5 * 60_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
  })
}

const Pick = ({ id, label, value, none, trends, first, onChange }: { id: string; label: string; value: string; none?: string; trends: DayTrends; first?: Trend; onChange: (key: string) => void }) => {
  const groups = groupTrends(trends.series.values())
  // What is measured by the same part comes first: that is what one compares with.
  const near = first && groupOf(first)
  return (
    <Field label={label} htmlFor={id} className="min-w-0 flex-1 basis-56">
      <Select id={id} value={value} onChange={event => onChange(event.target.value)}>
        {none ? <option value="">{none}</option> : null}
        {[...groups].sort((a, b) => Number(b.title === near) - Number(a.title === near)).map(group => (
          <optgroup key={group.title} label={group.title}>
            {group.trends.map(t => (
              <option key={t.key} value={t.key} disabled={t.key === first?.key}>
                {t.label}
              </option>
            ))}
          </optgroup>
        ))}
      </Select>
    </Field>
  )
}

type Opens = (run: NonNullable<Moment['run']>) => boolean
const NONE_OPEN: Opens = () => false

// One metric over the window with what is drawn around it: the range behind a line, or a bar for each count.
const TrendChart = ({ trend, label, series, height, span, history, marked = false, opens = NONE_OPEN, at, onAt }: { trend: Trend; label: string; series: 1 | 2; height: number; span: [number, number]; history: History | undefined; marked?: boolean; opens?: Opens; at: number | null; onAt: (at: number | null) => void }) => {
  const reach = useMemo(() => reachOf(trend.points), [trend.points])
  return (
    <TimeSeriesChart
      points={trend.points}
      unit={trend.unit}
      name={trend.label}
      label={label}
      series={series}
      height={height}
      span={span}
      bars={trend.counts}
      reach={reach}
      behind={(geometry: Geometry) => (
        <>
          <OpenSpans open={history?.open ?? []} geometry={geometry} />
          {reach ? <Band points={trend.points} geometry={geometry} className={series === 1 ? 'text-series-1' : 'text-series-2'} /> : null}
        </>
      )}
      over={marked ? geometry => <Moments moments={history?.moments ?? []} points={trend.points} geometry={geometry} opens={opens} /> : undefined}
      at={at}
      onAt={onAt}
      draw
    />
  )
}

const numbersOf = (trend: Trend, summary: NonNullable<ReturnType<typeof summaryOf>>): [string, number, string][] => {
  if (!trend.counts)
    return [
      ['Lowest', summary.lowest.v, momentText(summary.lowest.t)],
      ['Average', summary.average, `of ${summary.count} ${summary.count === 1 ? 'reading' : 'readings'}`],
      ['Highest', summary.highest.v, momentText(summary.highest.t)],
    ]
  const some = trend.points.filter(p => p.v > 0)
  const most = some.length ? trend.points.find(p => p.t === summary.highest.t) : undefined
  const last = some[some.length - 1]
  const during = (p: typeof last) => `${momentText(p.from ?? p.t)} to ${momentText(p.to ?? p.t)}`
  return [
    ['Most in one bar', most?.v ?? 0, most ? during(most) : 'none in this time'],
    ['Bars with failures', some.length, `of ${summary.count}`],
    ['Most recent', last?.v ?? 0, last ? during(last) : 'none in this time'],
  ]
}

const Numbers = ({ trend }: { trend: Trend }) => {
  const summary = summaryOf(trend.points)
  if (!summary) return null
  return (
    <dl className="grid grid-cols-3 divide-x divide-line border-y border-line text-sm" data-testid="explorer-numbers">
      {numbersOf(trend, summary).map(([label, value, when]) => (
        <div key={label} className="min-w-0 px-3 py-2.5 first:pl-0 sm:px-4">
          <dt className="text-xs text-fg-subtle">{label}</dt>
          <dd className="mt-0.5 font-semibold text-fg tabular">{formatUnit(value, trend.unit)}</dd>
          <dd className="text-xs text-fg-subtle tabular">{when}</dd>
        </div>
      ))}
    </dl>
  )
}

const WHAT: Record<Moment['kind'], string> = { opened: 'opened', changed: 'changed', cleared: 'cleared', started: '', sync_failed: '', configured: '' }

const Happened = ({ moments, hidesChanges, open, opens, onAt }: { moments: Moment[]; hidesChanges: boolean; open: Set<string>; opens: Opens; onAt: (at: number | null) => void }) => (
  <section>
    <h3 className="mb-1 text-sm font-medium text-fg">What happened</h3>
    {moments.length ? <ul className="max-h-44 overflow-y-auto scrollbar-thin" data-testid="explorer-moments">
      {grouped(moments).reverse().map((m, i) => {
        const href = m.run ? (opens(m.run) ? runHref(m.run) : null) : m.finding && open.has(m.finding) ? `/health?finding=${encodeURIComponent(m.finding)}` : null
        const body = (
          <>
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden className="shrink-0">
              <MomentMark moment={m} x={7} y={m.kind === 'started' ? 11 : 7} />
            </svg>
            <span className="min-w-0 flex-1 break-words text-fg-muted">
              {m.finding ? (
                <>
                  <span className="text-fg">{m.title}</span> {WHAT[m.kind]}
                </>
              ) : (
                m.title
              )}
            </span>
            <span className="shrink-0 text-xs text-fg-subtle tabular">{momentText(m.at)}</span>
          </>
        )
        const row = 'flex min-h-9 items-center gap-2.5 rounded-control px-1 py-1 text-sm'
        return (
          <li key={`${m.kind}-${m.at}-${i}`} onPointerEnter={() => onAt(m.at)} onPointerLeave={() => onAt(null)}>
            {href ? (
              <Link href={href} className={cn(row, 'transition-colors hover:bg-surface-2')}>
                {body}
                <ChevronRightIcon aria-hidden className="size-3 shrink-0 text-fg-subtle" />
              </Link>
            ) : (
              <div className={row}>{body}</div>
            )}
          </li>
        )
      })}
    </ul> : null}
    {hidesChanges ? <p className="mt-1 px-1 text-xs text-fg-subtle">This account can’t see configuration changes.</p> : null}
  </section>
)

const gapText = (trend: Trend, span: [number, number]) => {
  const { since: late, gaps } = coverageOf(trend.points, span)
  const since = late && (trend.since ?? late)
  const longest = gaps.length ? gaps.reduce((a, b) => (b.to - b.from > a.to - a.from ? b : a)) : null
  const between = longest && (longest.to === span[1] ? `since ${momentText(longest.from)}` : `between ${momentText(longest.from)} and ${momentText(longest.to)}`)
  return [
    since ? `Recorded since ${formatDateTime(since)}.` : null,
    longest && (gaps.length === 1 ? `No readings ${between}.` : `No readings at ${gaps.length} times, the longest ${between}.`),
  ].filter((s): s is string => Boolean(s))
}

const Body = ({ explored, trends, trend, stale, onChange }: { explored: Explored; trends: DayTrends; trend: Trend | undefined; stale: boolean; onChange: (next: Explored) => void }) => {
  const { health } = useHealth()
  const { pins, toggle, ready } = usePins()
  const [at, setAt] = useState<number | null>(null)
  const range = RANGES.find(r => r.hours === trends.hours) ?? RANGES[1]
  const span = useMemo<[number, number]>(() => [trends.until - trends.hours * 3600, trends.until], [trends.until, trends.hours])
  const events = useEvents(trends.hours, trends.until)
  const other = explored.with ? trends.series.get(explored.with) : undefined

  const cards = useMemo(() => (health?.catalog ? new Map(health.catalog.map(c => [c.class, c.card_id])) : NO_CARDS), [health])
  const known = useMemo<Known[]>(
    () => (health?.findings ?? []).map(f => ({ class: f.class, subject: f.subject, card_id: f.card_id, severity: f.severity, title: f.class_title || f.title, opened_at: whyOf(f).openedAt })),
    [health],
  )
  const history = useMemo(() => trend && historyOf(trend, span, events.data ?? null, known, cards), [trend, span, events.data, known, cards])
  const opensVault = useVaultLinks(history?.moments.some(m => m.run) ?? false)
  const opens: Opens = run => opensVault(run.vault, true)
  const last = trend?.points[trend.points.length - 1]
  const reading = trend ? readingOf(trend) : null
  const notes = trend ? gapText(trend, span) : []
  if (trend && reachOf(trend.points)) notes.push(`The line is the last value of every ${trends.hours > 168 ? 'hour' : 'five minutes'}, the band behind it goes from the lowest to the highest in that time.`)
  if (history?.truncatedAt) notes.push(`What happened before ${momentText(history.truncatedAt)} isn’t marked: there is too much of it.`)
  const pinned = pins.includes(explored.trend)
  const full = !pinned && pins.length >= PIN_LIMIT

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-h-[3.75rem]">
          {last && trend && reading !== null ? (
            <>
              <p className="text-3xl font-semibold tracking-tight text-fg" data-testid="explorer-value">
                <RollingText text={formatUnit(reading, trend.unit)} />
              </p>
              <p className="text-sm text-fg-subtle">{trend.counts ? `in ${range.words}` : `last reading, ${momentText(last.t)}`}</p>
            </>
          ) : null}
        </div>
        <Segmented label="Range" value={explored.range} onChange={id => onChange({ ...explored, range: id })} options={RANGES.map(r => ({ value: r.id, label: r.label }))} />
      </div>

      <div className={cn('transition-opacity duration-base', stale && 'opacity-50')} aria-busy={stale} data-testid="explorer-chart">
        {trend ? (
          <TrendChart
            key={`${explored.trend}-${range.id}`}
            trend={trend}
            label={reading === null ? `${trend.label}, ${range.words}: no readings` : `${trend.label}, ${range.words}: ${formatExact(reading, trend.unit)} ${trend.counts ? 'in all' : 'now'}`}
            series={1}
            height={280}
            span={span}
            history={history}
            marked
            opens={opens}
            at={at}
            onAt={setAt}
          />
        ) : (
          <TimeSeriesChart points={[]} unit="" name={explored.trend} label={`${explored.trend}, ${range.words}: no readings`} height={280} />
        )}
      </div>
      {notes.length ? (
        <p className="!mt-2 flex items-start gap-2 text-sm text-fg-muted" data-testid="explorer-notes">
          <CircleInfoIcon aria-hidden className="mt-[3px] size-3.5 shrink-0" />
          <span>{notes.join(' ')}</span>
        </p>
      ) : null}

      {trend ? <Numbers trend={trend} /> : <p className="text-sm text-fg-subtle">The server recorded nothing for this in {range.words}.</p>}

      <div className="flex flex-wrap items-end gap-3">
        <Pick id="explorer-metric" label="Metric" value={trend ? explored.trend : ''} none={trend ? undefined : 'Choose a metric'} trends={trends} onChange={key => key && onChange({ ...explored, trend: key, with: explored.with === key ? null : explored.with })} />
        <Pick id="explorer-with" label="Compare with" value={other?.key ?? ''} none="Nothing" trends={trends} first={trend} onChange={key => onChange({ ...explored, with: key || null })} />
        <Button variant="secondary" disabled={!ready || full || !trend} title={full ? `${PIN_LIMIT} trends are pinned already` : undefined} onClick={() => toggle(explored.trend)}>
          <PinIcon aria-hidden />
          {pinned ? 'Unpin' : 'Pin to overview'}
        </Button>
      </div>
      {full ? <p className="!mt-2 text-xs text-fg-subtle">{PIN_LIMIT} trends are pinned already. Unpin one on the overview first.</p> : null}

      {other ? (
        <section data-testid="explorer-compare">
          <div className="mb-1 flex items-center justify-between gap-3">
            <h3 className="min-w-0 text-sm">
              <span className="font-medium text-fg">{other.label}</span>
              <span className="ml-2 text-fg-muted tabular">{other.points.length ? formatUnit(readingOf(other), other.unit) : null}</span>
            </h3>
            <IconButton label={`Stop comparing with ${other.label}`} icon={XmarkIcon} size="icon-sm" tooltip={false} onClick={() => onChange({ ...explored, with: null })} />
          </div>
          <TrendChart key={`${other.key}-${range.id}`} trend={other} label={`${other.label}, ${range.words}`} series={2} height={140} span={span} history={history} at={at} onAt={setAt} />
        </section>
      ) : null}

      {history && (history.moments.length || history.hidesChanges) ? <Happened moments={history.moments} hidesChanges={history.hidesChanges} open={new Set(known.map(f => f.class))} opens={opens} onAt={setAt} /> : null}
    </div>
  )
}

export default function Explorer({ explored, onChange, onClose }: { explored: Explored; onChange: (next: Explored) => void; onClose: () => void }) {
  const hours = RANGES.find(r => r.id === explored.range)!.hours
  const query = useTrends(hours)
  const trends = query.data
  const trend = trends?.series.get(explored.trend)
  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        title={<span className="text-xl tracking-tight">{trend?.label ?? (trends ? 'This metric isn’t recorded' : 'Trend')}</span>}
        description={trend ? groupOf(trend) : undefined}
        size="xl"
        data-testid="trend-explorer"
        data-trend={explored.trend}
        className="max-h-[min(94dvh,960px)] max-sm:top-0 max-sm:left-0 max-sm:h-dvh max-sm:max-h-none max-sm:w-full max-sm:translate-0 max-sm:rounded-none">
        {trends ? (
          <Body explored={explored} trends={trends} trend={trend} stale={query.isPlaceholderData} onChange={onChange} />
        ) : query.isError ? (
          <div className="py-10 text-center text-sm text-fg-muted">
            <p>The trends can’t be read.</p>
            <Button size="sm" className="mt-3" onClick={() => void query.refetch()} loading={query.isFetching}>
              Try again
            </Button>
          </div>
        ) : (
          <div aria-hidden className="space-y-5">
            <Skeleton className="h-14 w-40" />
            <Skeleton className="h-[280px]" />
            <Skeleton className="h-16" />
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
