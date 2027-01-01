'use client'

// What is recorded of a vault over a day, a week or a month: one chart each, under one crosshair, with the range behind each line and
// its gaps left open. A chunk of its own, loaded when the section is unfolded.

import React, { useMemo, useState } from 'react'
import { cn } from '@/util/cn'
import { Segmented } from '@/components/ui/Tabs'
import { RollingText } from '@/components/ui/RollingText'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import { formatUnit } from '@/features/health/units'
import { readingOf, type Trend } from '@/features/health/trends/series'
import type { VaultDetail } from '@/features/vaults/model'
import { VaultChart } from '@/features/vaults/overview/VaultChart'
import { CHART_GRID, ChartPlaces } from '@/features/vaults/overview/ChartPlaces'
import { useVaultTrends, VAULT_SERIES } from '@/features/vaults/overview/trends'

const RANGES = [
  { value: '24', label: '24 h', words: 'last 24 hours' },
  { value: '168', label: '7 d', words: 'last 7 days' },
  { value: '720', label: '30 d', words: 'last 30 days' },
] as const

export default function VaultTrends({ vault }: { vault: VaultDetail }) {
  const [range, setRange] = useState<(typeof RANGES)[number]['value']>('168')
  const [at, setAt] = useState<number | null>(null)
  const { data, error, isPending, isPlaceholderData } = useVaultTrends(vault.id, Number(range))
  const shown = VAULT_SERIES.filter(s => !s.bucket || vault.type === 's3')
  const span = useMemo<[number, number]>(() => (data ? [data.until - data.hours * 3600, data.until] : [0, 0]), [data])
  const words = RANGES.find(r => Number(r.value) === data?.hours)?.words ?? ''
  return (
    <>
      <div className="mb-5">
        <Segmented
          label="Time range"
          value={range}
          onChange={next => {
            setRange(next)
            setAt(null)
          }}
          options={RANGES.map(({ value, label }) => ({ value, label }))}
        />
      </div>
      {isPending ? (
        <ChartPlaces charts={shown.length} range={false} />
      ) : !data ? (
        <p className="text-sm text-fg-subtle">{isWsError(error, 'denied') ? 'Your role can’t read the trends of this vault.' : `The trends can’t be read: ${errorMessage(error)}`}</p>
      ) : (
        <div className={cn(CHART_GRID, 'transition-opacity', isPlaceholderData && 'opacity-60')}>
          {shown.map(({ key, label }) => {
            const trend: Trend = data.series.get(key) ?? { key, label, unit: '', source: '', points: [], counts: false }
            const now = readingOf(trend)
            return (
              <figure key={key} className="min-w-0" data-testid="vault-chart" data-series={key}>
                <figcaption className="mb-2 flex h-5 items-baseline justify-between gap-3 text-sm">
                  <span className="truncate font-medium text-fg">{label}</span>
                  {now === null ? null : <RollingText text={formatUnit(now, trend.unit)} className="shrink-0 text-fg-muted" />}
                </figcaption>
                <VaultChart key={data.hours} trend={trend} span={span} words={words} at={at} onAt={setAt} />
              </figure>
            )
          })}
        </div>
      )}
    </>
  )
}
