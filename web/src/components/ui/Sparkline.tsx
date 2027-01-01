'use client'

import React, { useId } from 'react'
import { cn } from '@/util/cn'
import { sparkShape, type SparkPoint } from '@/components/ui/sparklineShape'

// Series colours, never status colours: what a value means is said by the chip beside it.
const SERIES = { 1: 'text-series-1', 2: 'text-series-2', 3: 'text-series-3' } as const

// A trend at reading size: a line, the band between the lowest and highest reading where the points carry one, and
// nothing where there are no samples. It draws itself from left to right once, when it appears: a mask is uncovered, so
// new samples later don't replay it and a gap is passed over at the same pace.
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
  className?: string
}) => {
  const mask = useId()
  const { lines, bands, dots } = sparkShape(points, { width, height, gapAfter, span, domain })
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${width} ${height}`} width={width} height={height} preserveAspectRatio={stretch ? 'none' : undefined} className={cn('shrink-0', SERIES[series], className)}>
      <mask id={mask} maskUnits="userSpaceOnUse" x="0" y="0" width={width} height={height}>
        <path d={`M0,${height / 2}H${width}`} pathLength={1} strokeDasharray={1} fill="none" stroke="#fff" strokeWidth={height} className="animate-draw" />
      </mask>
      <g mask={`url(#${mask})`}>
        {bands.map((d, i) => (
          <path key={i} d={d} fill="currentColor" opacity="0.18" />
        ))}
        {lines.map((d, i) => (
          <path key={i} d={d} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" vectorEffect={stretch ? 'non-scaling-stroke' : undefined} />
        ))}
        {dots.map(dot => (
          <circle key={dot.x} cx={dot.x} cy={dot.y} r="1.5" fill="currentColor" />
        ))}
      </g>
    </svg>
  )
}
