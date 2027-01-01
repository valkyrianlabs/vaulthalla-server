'use client'

import React, { useId, useState } from 'react'
import { cn } from '@/util/cn'
import { sparkShape, type SparkPoint } from '@/components/ui/sparklineShape'

// Series colours, never status colours: what a value means is said by the chip beside it.
const SERIES = { 1: 'text-series-1', 2: 'text-series-2', 3: 'text-series-3' } as const

// A trend at reading size: a line, the band between the lowest and highest reading where the points carry one, and
// nothing where there are no samples. It draws itself from left to right once, when it appears: a mask is uncovered, so
// new samples later don't replay it and a gap is passed over at the same pace. With a newer sample the line moves on by the
// time that passed, and the mark at its end goes to the new height. `live`: that mark breathes, because the page is being kept up
// to date. The same samples again move nothing.
export const Sparkline = ({
  points,
  label,
  series = 1,
  width = 120,
  height = 28,
  gapAfter,
  span,
  domain,
  stretch = false,
  live = false,
  className,
}: {
  points: SparkPoint[]
  // What it shows, for a screen reader: "CPU, last 24 hours: 12%, between 3% and 41%".
  label: string
  series?: keyof typeof SERIES
  width?: number
  height?: number
  gapAfter?: number
  span?: [number, number]
  domain?: [number, number]
  // Fills the size its class gives it; the line stays as thin.
  stretch?: boolean
  live?: boolean
  className?: string
}) => {
  const mask = useId()
  const { lines, bands, dots, last } = sparkShape(points, { width, height, gapAfter, span, domain })
  const from = span?.[0] ?? points[0]?.at ?? 0
  const to = span?.[1] ?? points[points.length - 1]?.at ?? 0
  const [drawn, setDrawn] = useState({ to, last, step: 0, dx: 0, dy: 0, turn: 0 })
  if (drawn.to !== to && last) {
    const step = Math.max(0, Math.min(width, ((to - drawn.to) / (to - from || 1)) * width))
    setDrawn({ to, last, step, dx: (drawn.last?.x ?? last.x) - last.x, dy: (drawn.last?.y ?? last.y) - last.y, turn: drawn.turn + 1 })
  }
  // A path without length is a round dot, also in a chart that is stretched.
  const end = last && `M${last.x},${last.y}h0`
  const dot = { d: end ?? undefined, fill: 'none', stroke: 'currentColor', strokeLinecap: 'round', vectorEffect: 'non-scaling-stroke' } as const
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${width} ${height}`} width={width} height={height} preserveAspectRatio={stretch ? 'none' : undefined} className={cn('shrink-0 overflow-visible', SERIES[series], className)}>
      <mask id={mask} maskUnits="userSpaceOnUse" x="0" y="0" width={width} height={height}>
        <path d={`M0,${height / 2}H${width}`} pathLength={1} strokeDasharray={1} fill="none" stroke="#fff" strokeWidth={height} className="animate-draw" />
      </mask>
      <g mask={`url(#${mask})`}>
        <g key={drawn.turn} className={drawn.turn ? 'animate-move-on' : undefined} style={{ '--step': `${drawn.step}px` } as React.CSSProperties}>
          {bands.map((d, i) => (
            <path key={i} d={d} fill="currentColor" opacity="0.18" />
          ))}
          {lines.map((d, i) => (
            <path key={i} d={d} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" vectorEffect={stretch ? 'non-scaling-stroke' : undefined} />
          ))}
          {dots.map(lone => (
            <circle key={lone.x} cx={lone.x} cy={lone.y} r="1.5" fill="currentColor" />
          ))}
        </g>
      </g>
      {end ? (
        <g key={`end-${drawn.turn}`} className={drawn.turn ? 'animate-settle' : 'animate-fade-in [animation-delay:420ms] [animation-fill-mode:backwards]'} style={{ '--dx': `${drawn.dx}px`, '--dy': `${drawn.dy}px` } as React.CSSProperties}>
          {live ? <path {...dot} strokeOpacity="0" className="animate-halo" /> : null}
          <path {...dot} strokeWidth="4.5" data-testid="spark-now" />
        </g>
      ) : null}
    </svg>
  )
}
