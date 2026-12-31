'use client'

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import { useSearchParams } from 'next/navigation'
import { useWs } from '@/lib/query'
import { useHello } from '@/lib/hello'
import { useCan } from '@/lib/permissions'
import { formatDuration, formatTime } from '@/lib/format'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import { Button } from '@/components/ui/Button'
import { useConnectionStatus } from '@/components/shell/ConnectionIndicator'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { HealthTabs } from '@/features/health/HealthShell'
import { useDayTrends, useOverview } from '@/features/health/hooks'
import { metricNumber } from '@/features/health/model'
import { findingsOf, splitFindings, type Finding } from '@/features/health/findings/model'
import { useHealthFindings } from '@/features/health/findings/queries'
import { useFindingActions } from '@/features/health/findings/useFindingActions'
import { Attention, type ResolvedFinding } from '@/features/health/overview/Attention'
import { CheckRows } from '@/features/health/overview/CheckRows'
import { Header } from '@/features/health/overview/Header'
import type { Origin } from '@/features/health/overview/Inspector'
import { PinnedTrends } from '@/features/health/overview/PinnedTrends'
import { Silenced } from '@/features/health/overview/Silenced'
import { checkRows, headline, type Headline } from '@/features/health/overview/checks'
import { keyOf, resolvedSince } from '@/features/health/overview/resolved'

const loadInspector = () => import('@/features/health/overview/Inspector')
const Inspector = dynamic(loadInspector, { ssr: false })

const PARAM = 'finding'

// The finding in the address (?finding=<class>, or <class>|<subject>). Opening one is a step Back undoes; closing takes that
// step back, or drops the parameter when the page was opened by the link itself.
const useInspected = () => {
  const inspected = useSearchParams().get(PARAM)
  const stepped = useRef(false)
  const go = (key: string | null, how: 'pushState' | 'replaceState') => {
    const url = new URL(window.location.href)
    if (key === null) url.searchParams.delete(PARAM)
    else url.searchParams.set(PARAM, key)
    window.history[how](null, '', url)
  }
  const open = (key: string) => {
    stepped.current = true
    go(key, 'pushState')
  }
  const close = () => {
    if (stepped.current) window.history.back()
    else go(null, 'replaceState')
    stepped.current = false
  }
  return { inspected, open, close }
}

// What cleared since the last answer, for as long as its card says so. The first answer clears nothing, and neither does one
// that couldn't be had.
const useResolved = (attention: Finding[] | undefined, raised: Finding[] | undefined, checkedAt: number) => {
  const [resolved, setResolved] = useState<ResolvedFinding[]>([])
  const before = useRef<Finding[] | null>(null)
  useEffect(() => {
    if (!attention || !raised) return
    const cleared = before.current ? resolvedSince(before.current, raised) : []
    before.current = attention
    const again = new Set(raised.map(keyOf))
    setResolved(prev => {
      const kept = prev.filter(r => !again.has(keyOf(r.finding)))
      return cleared.length || kept.length !== prev.length ? [...kept, ...cleared.map(r => ({ ...r, at: checkedAt }))] : prev
    })
  }, [attention, raised, checkedAt])
  const drop = useCallback((gone: ResolvedFinding) => setResolved(prev => prev.filter(r => r !== gone)), [])
  return [resolved, drop] as const
}

export function OverviewPage() {
  const connection = useConnectionStatus()
  const overview = useOverview()
  const listed = useHealthFindings()
  const trends = useDayTrends()
  const hello = useHello()
  const disk = useWs('trash.server.get', {}, { retry: false, refetchInterval: 60_000, staleTime: 30_000, select: d => d.server.disk })
  const syncing = useSyncSignal(state => state.sign)
  const hasSync = useSyncSignal(state => state.any)
  const canCost = useCan({ superAdmin: true })

  // Findings with their state. If they can't be had, the overview's own stand in, without state or controls.
  const health = useMemo(() => listed.data ?? (listed.isError && overview.data ? findingsOf(overview.data) : undefined), [listed.data, listed.isError, overview.data])
  const lists = useMemo(() => health && splitFindings(health), [health])
  const { actions, dialog } = useFindingActions(health?.can_manage ?? false)
  const [resolved, dropResolved] = useResolved(lists?.attention, health?.findings, health?.checked_at ?? 0)

  const unreachable = connection === 'reconnecting' || connection === 'closed' || (overview.isError && isWsError(overview.error, 'disconnected', 'timeout'))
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
  const rows = useMemo(() => (unreachable ? known?.map(r => ({ ...r, state: 'unknown' as const })) : known), [known, unreachable])

  const lastRead = overview.dataUpdatedAt ? formatTime(overview.dataUpdatedAt) : null
  const failed = overview.isError && !overview.data
  const words: Headline | null =
    unreachable ? { state: 'unknown', title: 'Can’t reach the server', detail: known ? null : 'It may be restarting. This page reconnects on its own.' }
    : failed ? { state: 'unknown', title: 'Health can’t be read', detail: errorMessage(overview.error) }
    : rows && health ? headline(rows, health.findings)
    : null

  // No server sends this metric yet; the header leaves the uptime out until one does.
  const uptime = metricNumber(overview.data?.cards.find(c => c.id === 'system.health'), 'uptime')
  const { inspected, open, close } = useInspected()
  const [origin, setOrigin] = useState<Origin | null>(null)
  const finding = health?.findings.find(f => keyOf(f) === inspected)
  const inspecting = inspected !== null && health !== undefined

  // The panel is a chunk of its own; with something to inspect it is fetched before anybody asks.
  const some = Boolean(lists?.attention.length)
  useEffect(() => {
    if (some) void loadInspector()
  }, [some])

  return (
    <div className="first:-mt-6">
      <div inert={inspecting}>
        <Header
          headline={words}
          version={hello.data?.server.version ?? null}
          uptime={uptime === null || unreachable ? null : formatDuration(Math.floor(uptime / 60) * 60)}
          live={connection === 'open' && !overview.isError && overview.data !== undefined}
          note={overview.isError || unreachable ? lastRead && `Last reading ${lastRead}` : null}
          dimmed={unreachable}
        />
        <HealthTabs className="mt-1 mb-5" />
        <div className="space-y-7">
          {failed && !unreachable ? (
            <Button size="sm" onClick={() => void overview.refetch()} loading={overview.isFetching}>
              Try again
            </Button>
          ) : null}
          <Attention
            attention={unreachable ? [] : (lists?.attention ?? [])}
            resolved={resolved}
            actions={actions}
            onInspect={(f, title) => {
              setOrigin(title && { rect: title.getBoundingClientRect(), fontSize: Number.parseFloat(getComputedStyle(title).fontSize), opener: title.closest('button') })
              open(keyOf(f))
            }}
            onGone={dropResolved}
          />
          <CheckRows
            rows={rows ?? (failed || unreachable ? checkRows({ overallStatus: 'unknown', errorCount: null, warningCount: null, checkedAt: null, attention: [], cards: [] }, { findings: [] }) : undefined)}
            hrefs={{ sync: hasSync ? '/sync' : null, cost: canCost ? '/cost' : null }}
            trends={trends.data}
            trendsPending={trends.isPending && !unreachable && !failed}
            stale={unreachable}
          />
          <PinnedTrends trends={trends.data} pending={trends.isPending && !unreachable} />
          <Silenced rows={lists?.silenced ?? []} actions={actions} />
        </div>
      </div>
      {inspecting ? (
        <Inspector
          key={inspected}
          cls={finding?.class ?? inspected.split('|')[0]}
          finding={finding}
          health={health}
          overview={overview.data}
          trends={trends.data}
          trendsPending={trends.isPending}
          actions={actions}
          origin={origin}
          onClose={() => {
            setOrigin(null)
            close()
          }}
        />
      ) : null}
      {dialog}
    </div>
  )
}
