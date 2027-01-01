'use client'

// What every Health page reads, in one place: one overview, one list of findings and one day of trends, the rows made of them and
// what the header says. The frame (HealthShell) holds it, so going from page to page asks for nothing again.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { useWs } from '@/lib/query'
import { formatTime } from '@/lib/format'
import { errorMessage, isAway } from '@/lib/ws/errors'
import { useConnectionStatus, useUnreachable } from '@/components/shell/ConnectionIndicator'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { useOverview, useTrends } from '@/features/health/hooks'
import { metricNumber } from '@/features/health/model'
import { findingsOf, splitFindings, type Finding } from '@/features/health/findings/model'
import { useHealthFindings } from '@/features/health/findings/queries'
import type { FindingActions } from '@/features/health/findings/useFindingActions'
import type { ResolvedFinding } from '@/features/health/overview/Attention'
import { checkRows, headline, type Headline } from '@/features/health/overview/checks'
import { keyOf, resolvedSince } from '@/features/health/overview/resolved'
import { pageHeadline, type HealthPage } from '@/features/health/pages'
import { num, obj } from '@/features/health/read'

// What cleared since the last answer, for as long as its card says so. The first answer clears nothing, and neither does one
// that couldn't be had. Worked out while rendering: with an effect the card was gone for one render, so the page jumped up by its
// height and the card unfolded once more to say that it was resolved.
const useResolved = (attention: Finding[] | undefined, raised: Finding[] | undefined, checkedAt: number) => {
  const [resolved, setResolved] = useState<ResolvedFinding[]>([])
  const [seen, setSeen] = useState<{ attention: Finding[]; raised: Finding[] } | null>(null)
  if (attention && raised && (seen?.attention !== attention || seen.raised !== raised)) {
    setSeen({ attention, raised })
    const cleared = seen ? resolvedSince(seen.attention, raised) : []
    const again = new Set(raised.map(keyOf))
    const kept = resolved.filter(r => !again.has(keyOf(r.finding)))
    if (cleared.length || kept.length !== resolved.length) setResolved([...kept, ...cleared.map(r => ({ ...r, at: checkedAt }))])
  }
  const drop = useCallback((gone: ResolvedFinding) => setResolved(prev => prev.filter(r => r !== gone)), [])
  return [resolved, drop] as const
}

// Since when the server runs, from the card or from the health report itself; null where it says neither. Read once a minute, and
// again when the server is back: it may have been restarted.
const useUptime = (card: number | null, open: boolean) => {
  const report = useWs('stats.system.health', null, { staleTime: 30_000, refetchInterval: 60_000, retry: false })
  const { refetch } = report
  const was = useRef(open)
  useEffect(() => {
    if (open && !was.current) void refetch()
    was.current = open
  }, [open, refetch])
  const raw = obj(report.data?.stats)
  return card ?? num(raw.uptime_seconds) ?? num(obj(raw.summary).uptime_seconds)
}

export const useHealthState = (page: HealthPage | undefined) => {
  const connection = useConnectionStatus()
  const overview = useOverview()
  const listed = useHealthFindings()
  const trends = useTrends()
  const disk = useWs('trash.server.get', {}, { retry: false, refetchInterval: 60_000, staleTime: 30_000, select: d => d.server.disk })
  const syncing = useSyncSignal(state => state.sign)

  // Findings with their state. If they can't be had, the overview's own stand in, without state or controls.
  const health = useMemo(() => listed.data ?? (listed.isError && overview.data ? findingsOf(overview.data) : undefined), [listed.data, listed.isError, overview.data])
  const lists = useMemo(() => health && splitFindings(health), [health])
  const [resolved, dropResolved] = useResolved(lists?.attention, health?.findings, health?.checked_at ?? 0)

  const unreachable = useUnreachable() || (overview.isError && isAway(overview.error))
  const known = useMemo(
    () =>
      overview.data && health ?
        checkRows(overview.data, {
          findings: [...health.findings].sort((a, b) => Number(b.severity === 'error') - Number(a.severity === 'error')),
          disk: disk.data,
          syncing: syncing?.kind === 'moving' ? syncing.text : null,
        })
      : undefined,
    [overview.data, health, disk.data, syncing],
  )
  // What was read before the server went away stays readable, and nothing says that it is still so.
  const rows = useMemo(() => (unreachable ? known?.map(r => ({ ...r, state: 'unknown' as const, word: null })) : known), [known, unreachable])

  const lastRead = overview.dataUpdatedAt ? formatTime(overview.dataUpdatedAt) : null
  const failed = overview.isError && !overview.data
  const words: Headline | null =
    unreachable ? { state: 'unknown', title: 'Can’t reach the server', detail: known ? null : 'It may be restarting. This page reconnects on its own.' }
    : failed ? { state: 'unknown', title: 'Health can’t be read', detail: errorMessage(overview.error) }
    : rows && health ? (page ? pageHeadline(page, rows, health.findings) : headline(rows, health.findings))
    : null

  const card = overview.data?.cards.find(c => c.id === 'system.health')
  const uptime = useUptime(metricNumber(card, 'uptime_seconds') ?? metricNumber(card, 'uptime'), connection === 'open')

  return {
    overview,
    health,
    lists,
    trends: trends.data,
    trendsPending: trends.isPending && !unreachable && !failed,
    disk: disk.data ?? null,
    rows,
    resolved,
    dropResolved,
    words,
    failed,
    unreachable,
    // Whether the page knows what there is to show. Until then its parts hold their places, so that what needs somebody doesn't push
    // down what stands there already.
    known: health !== undefined || failed || unreachable,
    // When the readings were last up to date; null while they are.
    asOf: unreachable ? lastRead : null,
    uptime: unreachable ? null : uptime,
    live: connection === 'open' && !overview.isError && overview.data !== undefined,
    note: overview.isError || unreachable ? lastRead && `Last reading ${lastRead}` : null,
  }
}

export interface HealthContext extends ReturnType<typeof useHealthState> {
  actions: FindingActions
  inspect: (finding: Finding, title: HTMLElement | null) => void
  explore: (trend: string) => void
}

const Context = createContext<HealthContext | null>(null)
export const HealthProvider = Context.Provider
export const useHealth = () => {
  const value = useContext(Context)
  if (!value) throw new Error('useHealth outside HealthShell')
  return value
}

// A card's number, for the line that says what a disclosure holds. null: not measured, and then the line leaves it out.
export const useMetric = () => {
  const { overview } = useHealth()
  return (card: string, key: string) => metricNumber(overview.data?.cards.find(c => c.id === `system.${card}`), key)
}
