'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { Button } from '@/components/ui/Button'
import { IconButton } from '@/components/ui/IconButton'
import { PinIcon, XmarkIcon } from '@/components/ui/icons'
import { TimeSeriesChart, formatUnit } from '@/features/health/charts'
import { PIN_LIMIT } from '@/features/health/overview/pins'
import { usePins } from '@/features/health/overview/usePins'
import type { DayTrends } from '@/features/health/overview/trends'
import { RollingText } from '@/features/health/overview/RollingText'

const PinDialog = dynamic(() => import('@/features/health/overview/PinDialog'), { ssr: false })

const Pinned = ({ id, trends, pending, onUnpin }: { id: string; trends: DayTrends | undefined; pending: boolean; onUnpin: () => void }) => {
  const trend = trends?.series.get(id)
  const last = trend?.points[trend.points.length - 1]
  const label = trend?.label ?? id
  return (
    <li className="panel group min-w-0 px-4 pt-3 pb-2" data-testid="health-pin" data-series={id}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="truncate text-sm text-fg-muted">{pending ? <span aria-hidden className="skeleton block h-4 w-28" /> : label}</h3>
          <p className="mt-0.5 h-7 text-lg font-semibold text-fg">{last && trend ? <RollingText text={formatUnit(last.v, trend.unit)} /> : null}</p>
        </div>
        <IconButton label={`Unpin ${label}`} icon={XmarkIcon} size="icon-sm" tooltip={false} className="-mr-2" onClick={onUnpin} />
      </div>
      {pending ? (
        <div aria-hidden className="skeleton h-[120px]" />
      ) : (
        <TimeSeriesChart series={trend ? [trend] : []} unit={trend?.unit ?? ''} height={120} label={`${label}, last 24 hours`} draw />
      )}
    </li>
  )
}

export const PinnedTrends = ({ trends, pending }: { trends: DayTrends | undefined; pending: boolean }) => {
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
