'use client'

// One metric, large: its last value, a range, a crosshair with exact values, when findings about it opened and cleared, what is
// missing, a second metric on a chart of its own under the same crosshair, and its pin. A chunk of its own, loaded when it opens.

import React, { useMemo, useState } from 'react'
import { cn } from '@/util/cn'
import { formatDateTime } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Select } from '@/components/ui/Field'
import { IconButton } from '@/components/ui/IconButton'
import { Skeleton } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { CircleInfoIcon, PinIcon, XmarkIcon } from '@/components/ui/icons'
import { TimeSeriesChart, type Geometry } from '@/features/health/charts'
import { formatExact, formatUnit } from '@/features/health/units'
import { whyOf } from '@/features/health/findings/evidence'
import { momentText } from '@/features/health/findings/when'
import { useTrends } from '@/features/health/hooks'
import { PIN_LIMIT } from '@/features/health/overview/pins'
import { RollingText } from '@/components/ui/RollingText'
import { usePins } from '@/features/health/overview/usePins'
import { useHealth } from '@/features/health/state'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { RANGES, type Explored } from '@/features/health/trends/address'
import { reachOf } from '@/features/health/trends/band'
import { Happened, useEvents, type Opens } from '@/features/health/trends/Happened'
import { Band, Moments, OpenSpans } from '@/features/health/trends/marks'
import { historyOf, type History, type Known } from '@/features/health/trends/moments'
import { groupOf, groupTrends } from '@/features/health/trends/find'
import { readingOf, type DayTrends, type Trend } from '@/features/health/trends/series'
import { coverageOf, summaryOf } from '@/features/health/trends/time'

const NO_CARDS = new Map<string, string>()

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
  const events = useEvents([trends.hours], trends.until - trends.hours * 3600, trends.until + 1)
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

      {history && (history.moments.length || history.hidesChanges) ? (
        <section>
          <h3 className="mb-1 text-sm font-medium text-fg">What happened</h3>
          <Happened moments={history.moments} hidesChanges={history.hidesChanges} open={new Set(known.map(f => f.class))} opens={opens} onAt={setAt} />
        </section>
      ) : null}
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
