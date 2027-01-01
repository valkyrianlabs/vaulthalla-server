'use client'

// Small SVG charts for the health pages. No chart library: a chart of one series over time with a crosshair, and a horizontal bar
// list. A series has a series colour, never a status colour.

import React, { useEffect, useId, useMemo, useRef, useState } from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { formatCompact, formatDateTime, formatPercent } from '@/lib/format'
import { formatExact, formatUnit } from '@/features/health/units'
import { sparkRuns } from '@/components/ui/sparklineShape'
import type { SeriesPoint } from '@/features/health/model'
import type { Moment, OpenSpan } from '@/features/health/trends/moments'
import { readingAt, timeTicks } from '@/features/health/trends/time'

const SERIES_COLORS = { 1: 'text-series-1', 2: 'text-series-2' } as const

// Tick labels: fewer decimals than tooltips.
const axisLabel = (value: number, unit: string, max: number) => {
  if (unit === 'ratio') return formatPercent(value, { digits: max < 0.1 ? 1 : 0 })
  if (unit === 'ops/s') return `${value < 10 ? value.toFixed(1) : formatCompact(value)}/s`
  if (unit === 'count') return formatCompact(value)
  return formatUnit(value, unit)
}

const useWidth = <T extends HTMLElement>() => {
  const ref = useRef<T>(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const observer = new ResizeObserver(entries => setWidth(Math.floor(entries[0].contentRect.width)))
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  return [ref, width] as const
}

// Nice-ish y ticks: 0 (or the min when negative), mid, max rounded up.
const niceMax = (max: number, unit: string) => {
  if (unit === 'ratio') return max <= 0 ? 1 : max > 1 ? niceMaxRaw(max) : Math.min(1, Math.max(max * 1.15, 0.0001))
  // Counts get integer ticks (0, 1, 2 at least).
  if (unit === 'count') return Math.max(2, Math.ceil(niceMaxRaw(max)))
  return niceMaxRaw(max)
}

const niceMaxRaw = (max: number) => {
  if (max <= 0) return 1
  const mag = 10 ** Math.floor(Math.log10(max))
  const steps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
  return (steps.find(s => s * mag >= max * 1.05) ?? 10) * mag
}

// A limit the server compared the series with: it is always drawn inside the chart, with its words.
export interface ChartLimit {
  value: number
  label: string
  tone: 'warn' | 'danger'
}

const TICK = new Intl.DateTimeFormat(undefined, { timeStyle: 'short' })
const DAY = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' })
const tickLabel = ({ at, day }: { at: number; day: boolean }) => (day ? DAY : TICK).format(at * 1000)

// One series over time, never two scales in one chart. A gap in the samples stays open. Hover, touch or the arrow keys move a
// crosshair that names the sample under it; `at` and `onAt` share it between charts of the same time. `draw`: the line draws itself
// once, when the chart appears. `mark`: a moment to point out, such as when a finding opened. `open` and `moments`: when findings
// about it were open, and what happened (the trend explorer).
export const TimeSeriesChart = ({
  points,
  unit,
  label,
  name,
  height = 160,
  className,
  series = 1,
  span,
  limit,
  mark,
  open,
  moments,
  at,
  onAt,
  draw = false,
}: {
  points: SeriesPoint[]
  unit: string
  // For a screen reader; `name` is what the crosshair calls it.
  label: string
  name: string
  height?: number
  className?: string
  series?: keyof typeof SERIES_COLORS
  // The window shown, so a series that starts late leaves its side empty.
  span?: [number, number]
  limit?: ChartLimit
  mark?: { t: number; label: string }
  open?: OpenSpan[]
  moments?: Moment[]
  at?: number | null
  onAt?: (at: number | null) => void
  draw?: boolean
}) => {
  const [ref, width] = useWidth<HTMLDivElement>()
  const clipId = useId()
  const [own, setOwn] = useState<number | null>(null)
  const hoverT = at === undefined ? own : at
  const setHover = onAt ?? setOwn

  const limitAt = limit?.value
  const [from, to] = span ?? [undefined, undefined]
  const geometry = useMemo(() => {
    if (points.length < 2 || width <= 0) return null
    const pad = { l: 52, r: 10, t: 8, b: 22 }
    const t0 = from ?? points[0].t
    const t1 = to ?? points[points.length - 1].t
    const values = [...points.map(p => p.v), ...(limitAt === undefined ? [] : [limitAt])]
    const vmin = Math.min(0, ...values)
    const vmax = niceMax(Math.max(...values), unit)
    const w = Math.max(1, width - pad.l - pad.r)
    const h = Math.max(1, height - pad.t - pad.b)
    const x = (t: number) => pad.l + (t1 === t0 ? w / 2 : ((t - t0) / (t1 - t0)) * w)
    const y = (v: number) => pad.t + h - ((v - vmin) / (vmax - vmin || 1)) * h
    const ticks = timeTicks(t0, t1, Math.max(2, Math.floor(w / 92))).filter(tick => x(tick.at) > pad.l + 14 && x(tick.at) < pad.l + w - 14)
    return { pad, t0, t1, vmin, vmax, w, h, x, y, ticks }
  }, [points, width, height, unit, limitAt, from, to])

  const nearest = (t: number) => points.reduce((best, p, i) => (Math.abs(p.t - t) < Math.abs(points[best].t - t) ? i : best), 0)

  const onMove = (event: React.PointerEvent<SVGSVGElement>) => {
    if (!geometry) return
    const px = event.clientX - event.currentTarget.getBoundingClientRect().left
    setHover(points[nearest(geometry.t0 + ((px - geometry.pad.l) / geometry.w) * (geometry.t1 - geometry.t0))].t)
  }

  const onKey = (event: React.KeyboardEvent) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return
    event.preventDefault()
    const now = hoverT === null ? points.length - 1 : nearest(hoverT)
    setHover(points[Math.max(0, Math.min(points.length - 1, now + (event.key === 'ArrowLeft' ? -1 : 1)))].t)
  }

  const read = hoverT === null ? null : readingAt(points, hoverT)
  const right = geometry && hoverT !== null && geometry.x(hoverT) > width / 2

  return (
    <div ref={ref} className={cn('relative min-w-0', className)} style={{ height }}>
      {geometry ? (
        <svg
          width={width}
          height={height}
          role="img"
          aria-label={label}
          tabIndex={0}
          className="block touch-pan-y overflow-visible rounded-control focus:outline-none focus-visible:outline-2 focus-visible:outline-accent"
          onPointerMove={onMove}
          onPointerDown={onMove}
          onPointerLeave={() => setHover(null)}
          onFocus={event => event.currentTarget.matches(':focus-visible') && setHover(points[points.length - 1].t)}
          onBlur={() => setHover(null)}
          onKeyDown={onKey}>
          <defs>
            <clipPath id={clipId}>
              <rect x={geometry.pad.l} y={0} width={geometry.w} height={geometry.pad.t + geometry.h + 1} />
            </clipPath>
          </defs>
          {open?.map((o, i) => (
            <rect
              key={i}
              data-testid="chart-open"
              x={geometry.x(Math.max(o.from, geometry.t0))}
              width={Math.max(1, geometry.x(Math.min(o.to, geometry.t1)) - geometry.x(Math.max(o.from, geometry.t0)))}
              y={geometry.pad.t}
              height={geometry.h}
              fill="currentColor"
              opacity={0.1}
              className={cn('animate-fade-in', o.severity === 'error' ? 'text-danger' : 'text-warn')}
            />
          ))}
          <g className="text-fg-faint" fontSize={10}>
            {[geometry.vmin, (geometry.vmin + geometry.vmax) / 2, geometry.vmax].map((v, i) => (
              <g key={i}>
                <line
                  x1={geometry.pad.l}
                  x2={geometry.pad.l + geometry.w}
                  y1={geometry.y(v)}
                  y2={geometry.y(v)}
                  stroke="currentColor"
                  strokeOpacity={i === 0 ? 0.5 : 0.2}
                  strokeDasharray={i === 0 ? undefined : '2 4'}
                />
                <text x={geometry.pad.l - 6} y={geometry.y(v)} dy="0.32em" textAnchor="end" fill="currentColor" className="tabular">
                  {axisLabel(v, unit, geometry.vmax)}
                </text>
              </g>
            ))}
            {geometry.ticks.map(tick => (
              <g key={tick.at}>
                <line x1={geometry.x(tick.at)} x2={geometry.x(tick.at)} y1={geometry.pad.t + geometry.h} y2={geometry.pad.t + geometry.h + 4} stroke="currentColor" strokeOpacity={0.5} />
                <text x={geometry.x(tick.at)} y={height - 5} textAnchor="middle" fill="currentColor" className="tabular">
                  {tickLabel(tick)}
                </text>
              </g>
            ))}
          </g>
          <g clipPath={`url(#${clipId})`} className={SERIES_COLORS[series]}>
            {sparkRuns(points.map(p => ({ at: p.t, value: p.v }))).map((run, j) => {
              const base = geometry.y(Math.max(0, geometry.vmin))
              const pts = run.map(p => [geometry.x(p.at), geometry.y(p.value)] as const)
              if (pts.length < 2) return <circle key={j} cx={pts[0][0]} cy={pts[0][1]} r={2} fill="currentColor" />
              const line = pts.map(([x, y], k) => `${k ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
              return (
                <g key={j}>
                  <path
                    d={`${line} L${pts[pts.length - 1][0].toFixed(1)},${base} L${pts[0][0].toFixed(1)},${base} Z`}
                    fill="currentColor"
                    opacity={0.1}
                    className={draw ? 'animate-fade-in' : undefined}
                  />
                  <path
                    d={line}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth={points.length > 600 ? 1.5 : 2}
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    {...(draw ? { pathLength: 1, strokeDasharray: 1, className: 'animate-draw' } : {})}
                  />
                </g>
              )
            })}
          </g>
          {limit ? (
            <g className={limit.tone === 'danger' ? 'text-danger' : 'text-warn'} fontSize={11}>
              <line
                x1={geometry.pad.l}
                x2={geometry.pad.l + geometry.w}
                y1={geometry.y(limit.value)}
                y2={geometry.y(limit.value)}
                stroke="currentColor"
                strokeOpacity={0.8}
                strokeDasharray="5 4"
              />
              <text
                x={geometry.pad.l + 4}
                y={geometry.y(limit.value) + (geometry.y(limit.value) < geometry.pad.t + 14 ? 13 : -5)}
                fill="currentColor"
                className="chart-label">
                {limit.label}
              </text>
            </g>
          ) : null}
          {mark && mark.t > geometry.t0 && mark.t < geometry.t1 ? (
            <g className="text-fg-muted" fontSize={11}>
              <line
                x1={geometry.x(mark.t)}
                x2={geometry.x(mark.t)}
                y1={geometry.pad.t}
                y2={geometry.pad.t + geometry.h}
                stroke="currentColor"
                strokeOpacity={0.6}
                strokeDasharray="2 3"
              />
              <text
                x={geometry.x(mark.t) + (geometry.x(mark.t) > width / 2 ? -5 : 5)}
                y={geometry.pad.t + 10}
                textAnchor={geometry.x(mark.t) > width / 2 ? 'end' : 'start'}
                fill="currentColor"
                className="chart-label">
                {mark.label}
              </text>
            </g>
          ) : null}
          {moments?.map((m, i) => {
            const on = readingAt(points, m.at)
            const [x, base] = [geometry.x(m.at), geometry.pad.t + geometry.h]
            return (
              <g key={`${m.kind}-${m.at}-${i}`} data-testid="chart-moment" data-kind={m.kind} className="animate-fade-in" style={{ animationDelay: `${Math.min(i * 60, 480)}ms` }}>
                <line x1={x} x2={x} y1={geometry.pad.t} y2={base} stroke="currentColor" strokeOpacity={0.55} strokeDasharray="2 3" className={MOMENT_TONE(m)} />
                <MomentMark moment={m} x={x} y={on && m.kind !== 'started' ? geometry.y(on.v) : base} />
              </g>
            )
          })}
          {hoverT !== null ? (
            <g className="pointer-events-none">
              <line
                x1={geometry.x(hoverT)}
                x2={geometry.x(hoverT)}
                y1={geometry.pad.t}
                y2={geometry.pad.t + geometry.h}
                className="text-fg-subtle"
                stroke="currentColor"
                strokeWidth={1}
              />
              {read ? <circle cx={geometry.x(read.t)} cy={geometry.y(read.v)} r={4} className={cn(SERIES_COLORS[series], 'stroke-bg')} fill="currentColor" strokeWidth={2} /> : null}
            </g>
          ) : null}
        </svg>
      ) : points.length > 1 ? null : (
        <div className="grid h-full place-items-center rounded-control border border-dashed border-line text-xs text-fg-faint">
          {points.length === 1 ? 'One reading so far' : 'No readings yet'}
        </div>
      )}
      {geometry && hoverT !== null ? (
        <div
          role="status"
          data-testid="chart-reading"
          className="pointer-events-none absolute top-1 z-10 min-w-32 rounded-control glass-strong px-2.5 py-2 text-xs shadow-pop"
          style={right ? { right: width - geometry.x(hoverT) + 10 } : { left: geometry.x(hoverT) + 10 }}>
          <div className="text-fg-subtle tabular">{formatDateTime(read?.t ?? hoverT)}</div>
          <div className="mt-0.5 text-base font-semibold text-fg tabular">{read ? formatExact(read.v, unit) : 'No reading'}</div>
          <div className="sr-only">{name}</div>
        </div>
      ) : null}
    </div>
  )
}

const MOMENT_TONE = (m: Moment) => (m.kind === 'started' ? 'text-fg-subtle' : m.kind === 'cleared' ? 'text-ok' : m.severity === 'error' ? 'text-danger' : 'text-warn')

// One shape per kind, so they are told apart without their colours: a full disc for a finding that opened (or got worse or
// better), a ring for one that cleared, a small upright triangle for the server that started.
export const MomentMark = ({ moment, x, y }: { moment: Moment; x: number; y: number }) =>
  moment.kind === 'started' ? (
    <path d={`M${x - 5},${y} h10 l-5,-8 z`} fill="currentColor" className={cn(MOMENT_TONE(moment), 'stroke-bg')} strokeWidth={1.5} strokeLinejoin="round" />
  ) : moment.kind === 'cleared' ? (
    <circle cx={x} cy={y} r={4.5} className={cn(MOMENT_TONE(moment), 'fill-bg')} stroke="currentColor" strokeWidth={2.5} />
  ) : (
    <circle cx={x} cy={y} r={5.5} fill="currentColor" className={cn(MOMENT_TONE(moment), 'stroke-bg')} strokeWidth={2} />
  )

export interface BarItem {
  key: string
  label: React.ReactNode
  value: number | null
  display: React.ReactNode
  tone?: Tone
  hint?: React.ReactNode
}

// Ranked horizontal bars (largest tables, busiest FUSE ops). Bars scale to the largest known value.
export const BarList = ({ items, className, emptyLabel = 'Nothing to show' }: { items: BarItem[]; className?: string; emptyLabel?: string }) => {
  const max = Math.max(0, ...items.map(i => (typeof i.value === 'number' ? i.value : 0)))
  if (!items.length) return <p className="py-4 text-center text-sm text-fg-faint">{emptyLabel}</p>
  return (
    <ul className={cn('space-y-2', className)}>
      {items.map(item => (
        <li key={item.key} className="group" title={typeof item.hint === 'string' ? item.hint : undefined}>
          <div className="flex items-baseline justify-between gap-3 text-sm">
            <span className="min-w-0 truncate text-fg-muted">{item.label}</span>
            <span className="shrink-0 font-medium text-fg tabular">{item.display}</span>
          </div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-surface-2">
            {typeof item.value === 'number' && item.value > 0 && max > 0 ? (
              <div
                className={cn('h-full rounded-full', item.tone ? toneClasses[item.tone].dot : 'bg-accent/70')}
                style={{ width: `${Math.max(1.5, (item.value / max) * 100)}%` }}
              />
            ) : null}
          </div>
        </li>
      ))}
    </ul>
  )
}
