'use client'

// The recorded runs of a vault as a strip, a mark for each: its outcome by shape, icon and colour. Pointing at one says what it
// was, selecting it opens its details (?run=<id>, so another page can lead to a run). A chunk of its own.

import React, { useMemo, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import { useSearchParams } from 'next/navigation'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { cn } from '@/util/cn'
import { toneClasses } from '@/lib/tone'
import { useHelloCapability } from '@/lib/hello'
import { formatDate, formatDateTime } from '@/lib/format'
import { isWsError } from '@/lib/ws/errors'
import { Button } from '@/components/ui/Button'
import { Panel } from '@/components/ui/Panel'
import { InlineError, Skeleton } from '@/components/ui/State'
import { STATS_POLL_MS } from '@/features/vaults/VaultShell'
import { useNow } from '@/features/vaults/progress/parts'
import { amountText, dayMarks, lengthText, reasonOf, RUNS_CAPABILITY, RUN_TONE, RUN_WORD, runIn, runLabel, runState, tallies, type RunState, type SyncRun } from '@/features/vaults/sync/runs/model'
import { RUN_ICON } from '@/features/vaults/sync/runs/icons'
import type { VaultDetail } from '@/features/vaults/model'

const RunDetails = dynamic(() => import('@/features/vaults/sync/runs/RunDetails'), { ssr: false })

const COMMAND = 'stats.vault.sync.runs'
const PAGE = 50

// What went wrong stands taller than what went well, and what has no end is dashed.
const SHAPE: Record<RunState, string> = {
  success: 'h-3 bg-current opacity-70',
  error: 'h-8 bg-current',
  stalled: 'h-8 border-y-[0.75rem] border-current',
  cancelled: 'h-5 border border-current',
  running: 'h-5 border border-dashed border-current animate-pulse',
  pending: 'h-3 border border-dashed border-current',
  silent: 'h-8 border border-dashed border-current',
}

const useRuns = (vaultId: number) =>
  useInfiniteQuery({
    queryKey: [COMMAND, { vault_id: vaultId }],
    queryFn: ({ pageParam, signal }) => api.send(COMMAND, { vault_id: vaultId, limit: PAGE, ...(pageParam === null ? {} : { before_id: pageParam }) }, { signal }),
    initialPageParam: null as number | null,
    getNextPageParam: page => page.stats.next_before,
    // Every page is read again, so a long strip is followed less closely.
    refetchInterval: query => STATS_POLL_MS * Math.max(1, query.state.data?.pages.length ?? 1),
    retry: false,
  })

// Opening a run is a step Back undoes. One the address opened itself has no step to take back.
const useOpened = () => {
  const stepped = useRef(false)
  const opened = runIn(useSearchParams())
  const href = (id: number | null) => {
    const url = new URL(window.location.href)
    if (id === null) url.searchParams.delete('run')
    else url.searchParams.set('run', String(id))
    return url.toString()
  }
  return {
    opened,
    open: (id: number) => {
      stepped.current = true
      window.history.pushState(null, '', href(id))
    },
    close: () => {
      if (stepped.current) window.history.back()
      else window.history.replaceState(null, '', href(null))
      stepped.current = false
    },
  }
}

// `place`: counted from the newest. The marks stand up from there back into the past; one that is new later does so alone.
const Mark = ({ run, place, now, day, tabbable, onPoint, onOpen }: { run: SyncRun; place: number; now: number; day: boolean; tabbable: boolean; onPoint: () => void; onOpen: () => void }) => {
  const state = runState(run, now)
  const Icon = RUN_ICON[state]
  return (
    <li className="relative shrink-0 pb-5">
      <button
        type="button"
        aria-haspopup="dialog"
        aria-label={runLabel(run, now)}
        data-testid="sync-run"
        data-run={run.id}
        data-state={state}
        tabIndex={tabbable ? 0 : -1}
        onPointerEnter={onPoint}
        onFocus={onPoint}
        onClick={onOpen}
        className={cn('flex h-14 w-6 flex-col items-center justify-end gap-1 rounded-sm pb-0.5 transition-colors hover:bg-surface-3 focus-visible:bg-surface-3', toneClasses[RUN_TONE[state]].text)}>
        <span aria-hidden className={cn('w-2 rounded-[2px]', state !== 'running' && 'origin-bottom animate-stand-up', SHAPE[state])} style={{ animationDelay: `${(place % PAGE) * 9}ms` }} />
        <Icon key={state} aria-hidden className="size-3.5 shrink-0 animate-mark-in" style={{ animationDelay: `${(place % PAGE) * 9}ms` }} />
      </button>
      {day ? <span className="pointer-events-none absolute bottom-0 left-1 border-l border-line-strong pl-1 text-[11px] leading-4 whitespace-nowrap text-fg-subtle">{DAY.format(run.started_at * 1000)}</span> : null}
    </li>
  )
}
const DAY = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' })

// The run one points at, or the newest: two lines that are always there, so nothing moves below them.
const Reading = ({ run, now }: { run: SyncRun; now: number }) => {
  const state = runState(run, now)
  const Icon = RUN_ICON[state]
  const reason = reasonOf(run)
  return (
    <div className="mt-2 min-h-[2.75rem] text-sm" data-testid="sync-run-reading">
      <p className="flex flex-wrap items-center gap-x-2 text-fg-muted tabular">
        <span className={cn('inline-flex items-center gap-1.5 font-medium', toneClasses[RUN_TONE[state]].text)}>
          <Icon aria-hidden className="size-3.5" />
          {RUN_WORD[state]}
        </span>
        <span>{[formatDateTime(run.started_at), lengthText(run, now), amountText(run)].filter(Boolean).join(' · ')}</span>
      </p>
      <p className="mt-0.5 line-clamp-2 break-words text-fg-subtle">{reason}</p>
    </div>
  )
}

const Strip = ({ vault }: { vault: VaultDetail }) => {
  const query = useRuns(vault.id)
  const { opened, open, close } = useOpened()
  const [pointed, setPointed] = useState<number | null>(null)
  const list = useRef<HTMLUListElement>(null)
  const pages = query.data?.pages
  const runs = useMemo(() => (pages ?? []).flatMap(page => page.stats.runs), [pages])
  const days = useMemo(() => dayMarks(runs), [runs])
  const now = useNow(runs.some(run => run.ended_at === null)) / 1000

  // Whoever can't read the vault's sync health is told so by the panel beside it.
  if (isWsError(query.error, 'denied')) return null
  const at = runs.find(run => run.id === pointed) ?? runs[0]

  // One stop for the Tab key; the arrows go from run to run, as they stand.
  const onKey = (event: React.KeyboardEvent) => {
    const from = runs.findIndex(run => run.id === at?.id)
    const to = { ArrowLeft: from + 1, ArrowRight: from - 1, Home: runs.length - 1, End: 0 }[event.key]
    if (to === undefined || !runs[to]) return
    event.preventDefault()
    list.current?.querySelector<HTMLElement>(`[data-run="${runs[to].id}"]`)?.focus()
  }

  return (
    <Panel title="Runs" description={runs.length ? 'Each mark is one run, the newest on the right.' : undefined}>
      <div data-testid="sync-runs">
        {query.isPending ? (
          <Skeleton className="h-24" />
        ) : runs.length && at ? (
          <>
            {/* In reverse, so the newest is in view at once and older ones are added without moving what one looks at. */}
            <ul ref={list} aria-label="Sync runs, the newest first" onKeyDown={onKey} onPointerLeave={() => setPointed(null)} className="-mx-1 flex scroll-edges-x flex-row-reverse justify-start overflow-x-auto px-1 pt-1 scrollbar-thin">
              {runs.map((run, i) => (
                <Mark key={run.id} run={run} place={i} now={now} day={days.has(run.id)} tabbable={run.id === at.id} onPoint={() => setPointed(run.id)} onOpen={() => open(run.id)} />
              ))}
            </ul>
            <Reading run={at} now={now} />
            <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-line/60 pt-3 text-xs text-fg-muted" data-testid="sync-runs-legend">
              {tallies(runs, now).map(({ state, count }) => {
                const Icon = RUN_ICON[state]
                return (
                  <li key={state} className="inline-flex items-center gap-1.5 tabular">
                    <Icon aria-hidden className={cn('size-3.5', toneClasses[RUN_TONE[state]].text)} />
                    {RUN_WORD[state]} {count}
                  </li>
                )
              })}
            </ul>
          </>
        ) : query.error ? null : (
          <p className="text-sm text-fg-subtle">No run is on record.</p>
        )}
        <InlineError error={query.error} className="mt-3" />
        <div className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <p className="text-xs text-fg-subtle">
            {runs.length && !query.hasNextPage && !query.error ? `These are all on record, since ${formatDate(runs[runs.length - 1].started_at)}. ` : ''}
            Runs are kept up to 30 days. A busy server keeps fewer of those that succeeded.
          </p>
          {query.hasNextPage ? (
            <Button size="sm" loading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>
              Show older runs
            </Button>
          ) : query.error && !runs.length ? (
            <Button size="sm" loading={query.isFetching} onClick={() => void query.refetch()}>
              Try again
            </Button>
          ) : null}
        </div>
      </div>
      {opened !== null && !query.isPending ? <RunDetails key={opened} id={opened} vault={vault} known={runs.find(run => run.id === opened)} now={now} onClose={close} /> : null}
    </Panel>
  )
}

// Nothing at all on a server that doesn't tell its runs.
export default function RunStrip({ vault }: { vault: VaultDetail }) {
  return useHelloCapability(RUNS_CAPABILITY) ? <Strip vault={vault} /> : null
}
