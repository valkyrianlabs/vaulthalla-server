'use client'

// What the trend explorer draws around a line: the range of each point's time behind it, when findings were open, and what happened.

import React from 'react'
import { useRouter } from 'next/navigation'
import { cn } from '@/util/cn'
import type { Geometry } from '@/features/health/charts'
import { runHref, type Moment, type OpenSpan } from '@/features/health/trends/moments'
import { bandRuns } from '@/features/health/trends/band'
import { readingAt, type Sample } from '@/features/health/trends/time'

export const Band = ({ points, geometry: g, className }: { points: Sample[]; geometry: Geometry; className: string }) => (
  <g clipPath={g.clip} className={cn('animate-fade-in', className)} data-testid="chart-band">
    {bandRuns(points).map(run => (
      <path
        key={run[0].t}
        d={`M${[...run.map(p => [p.t, p.max]), ...[...run].reverse().map(p => [p.t, p.min])].map(([t, v]) => `${g.x(t).toFixed(1)},${g.y(v).toFixed(1)}`).join('L')}Z`}
        fill="currentColor"
        opacity={0.22}
      />
    ))}
  </g>
)

export const OpenSpans = ({ open, geometry: g }: { open: OpenSpan[]; geometry: Geometry }) => (
  <>
    {open.map((o, i) => (
      <rect
        key={i}
        data-testid="chart-open"
        x={g.x(Math.max(o.from, g.t0))}
        width={Math.max(1, g.x(Math.min(o.to, g.t1)) - g.x(Math.max(o.from, g.t0)))}
        y={g.pad.t}
        height={g.h}
        fill="currentColor"
        opacity={0.1}
        className={cn('animate-fade-in', o.severity === 'error' ? 'text-danger' : 'text-warn')}
      />
    ))}
  </>
)

const TONE = (m: Moment) => (m.kind === 'started' ? 'text-fg-subtle' : m.kind === 'cleared' ? 'text-ok' : m.severity === 'error' ? 'text-danger' : 'text-warn')

// One shape per kind, so they are told apart without their colours: a full disc for a finding that opened (or got worse or
// better), a ring for one that cleared, a small upright triangle for the server that started, a cross for a sync that failed.
export const MomentMark = ({ moment, x, y }: { moment: Moment; x: number; y: number }) =>
  moment.kind === 'started' ? (
    <path d={`M${x - 5},${y} h10 l-5,-8 z`} fill="currentColor" className={cn(TONE(moment), 'stroke-bg')} strokeWidth={1.5} strokeLinejoin="round" />
  ) : moment.kind === 'sync_failed' ? (
    <path d={`M${x - 3.5},${y - 3.5} l7,7 m0,-7 l-7,7`} fill="none" stroke="currentColor" strokeWidth={2.25} strokeLinecap="round" className={TONE(moment)} />
  ) : moment.kind === 'cleared' ? (
    <circle cx={x} cy={y} r={4.5} className={cn(TONE(moment), 'fill-bg')} stroke="currentColor" strokeWidth={2.5} />
  ) : (
    <circle cx={x} cy={y} r={5.5} fill="currentColor" className={cn(TONE(moment), 'stroke-bg')} strokeWidth={2} />
  )

// Failed syncs keep to a lane at the foot of the chart: there can be many, and they aren't about the line. Of those that would
// lie on each other the newest stays. A click on one opens its run; the list below the chart is the way for the keyboard.
export const Moments = ({ moments, points, geometry: g }: { moments: Moment[]; points: Sample[]; geometry: Geometry }) => {
  const router = useRouter()
  const base = g.pad.t + g.h
  const syncs: { m: Moment; x: number }[] = []
  for (const m of [...moments].reverse()) {
    const x = g.x(m.at)
    if (m.run && !syncs.some(s => s.x - x < 10)) syncs.push({ m, x })
  }
  return (
    <>
      {moments.filter(m => !m.run).map((m, i) => {
        const on = readingAt(points, m.at)
        const x = g.x(m.at)
        return (
          <g key={`${m.kind}-${m.at}-${i}`} data-testid="chart-moment" data-kind={m.kind} className="animate-fade-in" style={{ animationDelay: `${Math.min(i * 60, 480)}ms` }}>
            <line x1={x} x2={x} y1={g.pad.t} y2={base} stroke="currentColor" strokeOpacity={0.55} strokeDasharray="2 3" className={TONE(m)} />
            <MomentMark moment={m} x={x} y={on && m.kind !== 'started' ? g.y(on.v) : base} />
          </g>
        )
      })}
      {syncs.map(({ m, x }) => (
        <g key={`sync-${m.run!.id}`} data-testid="chart-moment" data-kind={m.kind} className="cursor-pointer animate-fade-in" onClick={() => router.push(runHref(m.run!))}>
          <title>{m.title}</title>
          <rect x={x - 10} y={base - 20} width={20} height={22} fill="transparent" />
          <MomentMark moment={m} x={x} y={base - 9} />
        </g>
      ))}
    </>
  )
}
