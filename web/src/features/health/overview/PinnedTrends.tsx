'use client'

// A chunk of its own, with the chart: PinsBones keeps its place on the overview until it is there.

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { Button } from '@/components/ui/Button'
import { IconButton } from '@/components/ui/IconButton'
import { PinIcon, XmarkIcon } from '@/components/ui/icons'
import { TimeSeriesChart } from '@/features/health/charts'
import { formatUnit } from '@/features/health/units'
import { PIN_LIMIT } from '@/features/health/overview/pins'
import { usePins } from '@/features/health/overview/usePins'
import { readingOf, type DayTrends } from '@/features/health/trends/series'
import { useHealth } from '@/features/health/state'
import { RollingText } from '@/features/health/overview/RollingText'

const PinDialog = dynamic(() => import('@/features/health/overview/PinDialog'), { ssr: false })

const Pinned = ({ id, trends, pending, onUnpin }: { id: string; trends: DayTrends | undefined; pending: boolean; onUnpin: () => void }) => {
  const trend = trends?.series.get(id)
  const last = trend?.points[trend.points.length - 1]
  const label = trend?.label ?? id
  const { explore } = useHealth()
  return (
    <li className="panel group min-w-0 px-4 pt-3 pb-2" data-testid="health-pin" data-series={id}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm text-fg-muted">
            {pending ? (
              <span aria-hidden className="skeleton block h-4 w-28" />
            ) : trend ? (
              <button type="button" aria-haspopup="dialog" className="block max-w-full cursor-zoom-in truncate transition-colors hover:text-fg" onClick={() => explore(id)}>
                {label}
              </button>
            ) : (
              label
            )}
          </h3>
          <p className="mt-0.5 h-7 text-lg font-semibold text-fg">{last && trend ? <RollingText text={formatUnit(readingOf(trend), trend.unit)} /> : null}</p>
        </div>
        <IconButton label={`Unpin ${label}`} icon={XmarkIcon} size="icon-sm" tooltip={false} className="-mr-2" onClick={onUnpin} />
      </div>
      {pending ? (
        <div aria-hidden className="skeleton h-[120px]" />
      ) : (
        // The name above is the way in for the keyboard; a click on the chart is a shortcut to the same.
        <div className={trend && 'cursor-zoom-in'} onClick={() => trend && explore(id)}>
          <TimeSeriesChart points={trend?.points ?? []} unit={trend?.unit ?? ''} height={120} label={`${label}, last 24 hours`} name={label} bars={trend?.counts} draw />
        </div>
      )}
    </li>
  )
}

export default function PinnedTrends({ trends, pending }: { trends: DayTrends | undefined; pending: boolean }) {
  const { pins, toggle, ready } = usePins()
  const [choosing, setChoosing] = useState(false)
  if (!ready) return null
  return (
    <section aria-labelledby="health-pins">
      <div className="mb-2.5 flex min-h-8 items-center justify-between gap-3 px-2 sm:px-3">
        <h2 id="health-pins" className={pins.length ? 'text-[15px] font-semibold text-fg' : 'sr-only'}>
          Pinned trends
        </h2>
        <Button variant="ghost" size="sm" className={pins.length ? undefined : '-ml-3'} onClick={() => setChoosing(true)} disabled={!trends?.series.size && !pins.length}>
          <PinIcon aria-hidden />
          {pins.length ? 'Change' : 'Pin a trend'}
        </Button>
      </div>
      {pins.length ? (
        <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {pins.map(id => (
            <Pinned key={id} id={id} trends={trends} pending={pending} onUnpin={() => toggle(id)} />
          ))}
        </ul>
      ) : null}
      {choosing ? <PinDialog open onOpenChange={setChoosing} trends={trends} pins={pins} onToggle={toggle} limit={PIN_LIMIT} /> : null}
    </section>
  )
}
