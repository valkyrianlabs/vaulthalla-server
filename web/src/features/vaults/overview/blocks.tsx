'use client'

import React from 'react'
import { cn } from '@/util/cn'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { RollingText } from '@/components/ui/RollingText'
import { DASH, formatTime, titleCase } from '@/lib/format'
import { toneClasses, type Tone } from '@/lib/tone'
import { StatusIcon, hasStatusIcon } from '@/components/ui/StatusIcon'

// The figures of the Sync tab's status panel.

const NA = 'not available'

const missing = (value: React.ReactNode) => value === null || value === undefined || value === DASH || value === ''

export const Metric = ({
  label,
  value,
  hint,
  tone,
  className,
  relative = false,
}: {
  label: React.ReactNode
  value: React.ReactNode
  hint?: React.ReactNode
  tone?: Tone
  className?: string
  // "5 minutes ago": another text because time passed, not because something changed.
  relative?: boolean
}) => {
  const none = missing(value)
  return (
    <div className={cn('min-w-0', className)}>
      <dt className="truncate text-[11px] font-medium tracking-wide text-fg-subtle uppercase">{label}</dt>
      <dd className={cn('mt-0.5 flex items-center gap-1 text-[15px] font-semibold text-fg tabular', none && 'text-sm font-normal text-fg-faint', !none && tone && toneClasses[tone].text)}>
        {!none && tone && hasStatusIcon(tone) ? <StatusIcon tone={tone} /> : null}
        <span className="min-w-0 break-words">{none ? NA : typeof value === 'string' && !relative ? <RollingText text={value} /> : value}</span>
      </dd>
      {hint ? <dd className="text-xs break-words text-fg-subtle tabular">{hint}</dd> : null}
    </div>
  )
}

export const MetricGrid = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <dl className={cn('grid grid-cols-[repeat(auto-fill,minmax(6.5rem,1fr))] gap-x-5 gap-y-4', className)}>{children}</dl>
)

// A backend status as a badge, labelled with the backend's own word.
// `since`: the server is away, and that is when it was last heard: nobody knows whether it still syncs.
export const StatusBadge = ({ status, since }: { status: string | null | undefined; since?: number | null }) =>
  since ?
    <Badge tone="unknown" dot>
      Unknown since {formatTime(since)}
    </Badge>
  : status ? <SeverityBadge severity={status} label={titleCase(status)} />
  : <SeverityBadge severity={null} label="Unknown" />
