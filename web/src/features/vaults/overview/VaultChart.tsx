'use client'

import React, { useMemo } from 'react'
import { TimeSeriesChart } from '@/features/health/charts'
import { reachOf } from '@/features/health/trends/band'
import { Band } from '@/features/health/trends/marks'
import type { Trend } from '@/features/health/trends/series'
import { CHART_HEIGHT } from '@/features/vaults/overview/ChartPlaces'

// One series over its time, with the range of each point behind the line.
export const VaultChart = ({ trend, span, words, height = CHART_HEIGHT, at, onAt }: { trend: Trend; span: [number, number]; words: string; height?: number; at?: number | null; onAt?: (at: number | null) => void }) => {
  const reach = useMemo(() => reachOf(trend.points), [trend.points])
  return (
    <TimeSeriesChart
      points={trend.points}
      unit={trend.unit}
      name={trend.label}
      label={`${trend.label}, ${words}`}
      height={height}
      span={span}
      reach={reach}
      behind={reach && (geometry => <Band points={trend.points} geometry={geometry} className="text-series-1" />)}
      at={at}
      onAt={onAt}
      draw
    />
  )
}
