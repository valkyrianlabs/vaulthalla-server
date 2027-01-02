'use client'

// What happened in a stretch of time, a line each with its mark: below a trend, and before a finding opened.

import React from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { cn } from '@/util/cn'
import { useHelloCapability } from '@/lib/hello'
import { ChevronRightIcon } from '@/components/ui/icons'
import { momentText } from '@/features/health/findings/when'
import { MomentMark } from '@/features/health/trends/marks'
import { grouped, runHref, type Moment } from '@/features/health/trends/moments'

const EVENTS = 'health.events.list'

// What happened in the window (capability health.evidence). The server writes each call into the audit trail, so it is asked once
// per `range` and never again on its own. Read loosely: a console built before the contract had it can ask as well.
export const useEvents = (range: (string | number)[], since: number, until: number) => {
  const capable = useHelloCapability('health.evidence')
  return useQuery({
    queryKey: [EVENTS, ...range],
    // No signal: an answer nobody waits for any more is still the one the next look uses.
    queryFn: () => (api.send as unknown as (command: string, payload: unknown) => Promise<unknown>)(EVENTS, { since, until, limit: 500 }),
    enabled: capable,
    staleTime: 5 * 60_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
  })
}

// Whether this account may open that run.
export type Opens = (run: NonNullable<Moment['run']>) => boolean

const WHAT: Record<Moment['kind'], string> = { opened: 'opened', changed: 'changed', cleared: 'cleared', started: '', sync_failed: '', configured: '', fix: '' }

// `open`: the classes of the findings that are open now, which can be looked at. `onAt`: the moment that is pointed at.
export const Happened = ({ moments, hidesChanges, open, opens, onAt }: { moments: Moment[]; hidesChanges: boolean; open: Set<string>; opens: Opens; onAt?: (at: number | null) => void }) => (
  <>
    {moments.length ? <ul className="max-h-44 overflow-y-auto scrollbar-thin" data-testid="explorer-moments">
      {grouped(moments).reverse().map((m, i) => {
        const href = m.run ? (opens(m.run) ? runHref(m.run) : null) : m.finding && open.has(m.finding) ? `/health?finding=${encodeURIComponent(m.finding)}` : null
        const body = (
          <>
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden className="shrink-0">
              <MomentMark moment={m} x={7} y={m.kind === 'started' ? 11 : 7} />
            </svg>
            <span className="min-w-0 flex-1 break-words text-fg-muted">
              {m.finding ? (
                <>
                  <span className="text-fg">{m.title}</span> {WHAT[m.kind]}
                </>
              ) : (
                m.title
              )}
            </span>
            <span className="shrink-0 text-xs text-fg-subtle tabular">{momentText(m.at)}</span>
          </>
        )
        const row = 'flex min-h-9 items-center gap-2.5 rounded-control px-1 py-1 text-sm'
        return (
          <li key={`${m.kind}-${m.at}-${i}`} onPointerEnter={() => onAt?.(m.at)} onPointerLeave={() => onAt?.(null)}>
            {href ? (
              <Link href={href} className={cn(row, 'transition-colors hover:bg-surface-2')}>
                {body}
                <ChevronRightIcon aria-hidden className="size-3 shrink-0 text-fg-subtle" />
              </Link>
            ) : (
              <div className={row}>{body}</div>
            )}
          </li>
        )
      })}
    </ul> : null}
    {hidesChanges ? <p className="mt-1 px-1 text-xs text-fg-subtle">This account can’t see configuration changes.</p> : null}
  </>
)
