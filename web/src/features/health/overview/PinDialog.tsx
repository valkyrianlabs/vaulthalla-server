'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'
import { Checkbox } from '@/components/ui/Choice'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Input } from '@/components/ui/Field'
import { formatUnit } from '@/features/health/charts'
import { DaySparkline } from '@/features/health/overview/CheckRows'
import type { DayTrends } from '@/features/health/overview/trends'

// Loaded with next/dynamic and mounted only while open. A choice is saved as it is made.
export default function PinDialog({
  open,
  onOpenChange,
  trends,
  pins,
  onToggle,
  limit,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  trends: DayTrends | undefined
  pins: string[]
  onToggle: (key: string) => void
  limit: number
}) {
  const [search, setSearch] = useState('')
  const words = search.toLowerCase().split(/\s+/).filter(Boolean)
  const all = [...(trends?.series.values() ?? [])].sort((a, b) => a.label.localeCompare(b.label))
  const found = all.filter(t => words.every(w => `${t.label} ${t.key}`.toLowerCase().includes(w)))
  const full = pins.length >= limit
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Pinned trends" description={`Up to ${limit}, shown on the overview for your account.`} data-testid="health-pin-dialog">
        <Input type="search" aria-label="Find a trend" placeholder="Find a trend" value={search} onChange={event => setSearch(event.target.value)} />
        <p role="status" className="mt-2 h-5 text-xs text-fg-subtle">
          {full ? 'Unpin one to choose another.' : `${pins.length} of ${limit} pinned`}
        </p>
        <ul className="-mx-2 mt-1 h-80 overflow-y-auto scrollbar-thin">
          {found.map(trend => {
            const pinned = pins.includes(trend.key)
            const id = `pin-${trend.key}`
            const last = trend.points[trend.points.length - 1]
            return (
              <li key={trend.key}>
                <label
                  htmlFor={id}
                  className={cn('flex min-h-11 items-center gap-3 rounded-control px-2 py-1.5 text-sm', full && !pinned ? 'opacity-50' : 'cursor-pointer hover:bg-surface-2')}>
                  <Checkbox id={id} checked={pinned} disabled={full && !pinned} onCheckedChange={() => onToggle(trend.key)} />
                  <span className="min-w-0 flex-1 truncate text-fg">{trend.label}</span>
                  <span className="text-xs text-fg-subtle tabular">{last ? formatUnit(last.v, trend.unit) : null}</span>
                  {trends ? <DaySparkline trend={trend} until={trends.until} width={72} height={20} className="max-sm:hidden" /> : null}
                </label>
              </li>
            )
          })}
          {found.length ? null : <li className="px-2 py-6 text-center text-sm text-fg-subtle">No trend matches.</li>}
        </ul>
      </DialogContent>
    </Dialog>
  )
}
