import React from 'react'
import { cn } from '@/util/cn'
import { toneClasses, type Tone } from '@/lib/tone'
import { DASH } from '@/lib/format'
import { RollingText } from '@/components/ui/RollingText'
import { StatusIcon, hasStatusIcon } from '@/components/ui/StatusIcon'

// A labelled value. `value` null/undefined renders "not available" — never 0, never a healthy tone.
export const StatTile = ({
  label,
  value,
  hint,
  tone,
  className,
  icon: Icon,
  settles = false,
}: {
  label: React.ReactNode
  value: React.ReactNode | null | undefined
  hint?: React.ReactNode
  tone?: Tone
  className?: string
  icon?: React.ComponentType<React.SVGProps<SVGSVGElement>>
  // A figure that changes now and then, not with every reading: a new one rolls in.
  settles?: boolean
}) => {
  const missing = value === null || value === undefined || value === DASH
  return (
    <div className={cn('min-w-0 rounded-card border border-line bg-surface-1 px-3.5 py-3', className)}>
      <div className="flex items-center gap-1.5 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">
        {Icon ? <Icon className="size-3.5" aria-hidden /> : null}
        <span className="truncate">{label}</span>
      </div>
      <div
        className={cn(
          'mt-1 flex items-center gap-1.5 text-lg font-semibold tabular text-fg',
          missing && 'text-base font-normal text-fg-faint',
          !missing && tone && toneClasses[tone].text,
        )}>
        {!missing && tone && hasStatusIcon(tone) ? <StatusIcon tone={tone} className="size-4" /> : null}
        <span className="truncate">{missing ? 'not available' : settles && (typeof value === 'string' || typeof value === 'number') ? <RollingText text={value} /> : value}</span>
      </div>
      {hint ? <div className="mt-0.5 truncate text-xs text-fg-subtle">{hint}</div> : null}
    </div>
  )
}

export const StatGrid = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <div className={cn('grid grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-4', className)}>{children}</div>
)

// Horizontal usage bar. `ratio` null renders an empty, neutral track labelled unknown.
export const Meter = ({
  ratio,
  tone = 'accent',
  className,
  label,
}: {
  ratio: number | null | undefined
  tone?: Tone
  className?: string
  label?: string
}) => {
  const known = typeof ratio === 'number' && Number.isFinite(ratio)
  const pct = known ? Math.max(0, Math.min(1, ratio as number)) * 100 : 0
  return (
    <div
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={known ? Math.round(pct) : undefined}
      aria-valuetext={known ? `${pct.toFixed(0)}%` : 'unknown'}
      className={cn('h-1.5 w-full overflow-hidden rounded-full bg-surface-3', !known && 'bg-[repeating-linear-gradient(45deg,transparent_0_4px,rgb(255_255_255/0.05)_4px_8px)]', className)}>
      {known ? <div className={cn('h-full rounded-full animate-uncover transition-[width] duration-slow ease-enter', toneClasses[tone].dot)} style={{ width: `${pct}%` }} /> : null}
    </div>
  )
}

export interface BarDatum {
  label: string
  value: number | null
  tone?: Tone
}

// Proportional segments in one bar, with a legend. Unknown values are listed but not drawn.
export const SegmentBar = ({ data, className, total }: { data: BarDatum[]; className?: string; total?: number | null }) => {
  const known = data.filter(d => typeof d.value === 'number' && (d.value as number) > 0)
  const sum = total ?? known.reduce((acc, d) => acc + (d.value as number), 0)
  return (
    <div className={className}>
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-surface-3 [&>*]:animate-uncover">
        {sum > 0
          ? known.map(d => (
              <div
                key={d.label}
                title={d.label}
                className={cn('h-full transition-[width] duration-slow first:rounded-l-full last:rounded-r-full', toneClasses[d.tone ?? 'accent'].dot)}
                style={{ width: `${((d.value as number) / sum) * 100}%` }}
              />
            ))
          : null}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg-subtle">
        {data.map(d => (
          <li key={d.label} className="inline-flex items-center gap-1.5">
            <span className={cn('size-2 rounded-full', toneClasses[d.tone ?? 'accent'].dot)} />
            {d.label}
          </li>
        ))}
      </ul>
    </div>
  )
}
