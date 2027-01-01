'use client'

import React, { Suspense, useEffect, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import { usePathname, useSearchParams } from 'next/navigation'
import { LinkTabs, type LinkTab } from '@/components/ui/Tabs'
import { ErrorState } from '@/components/ui/State'
import { Button } from '@/components/ui/Button'
import { ChartLineIcon, DatabaseIcon, FolderTreeIcon, GaugeHighIcon, HardDriveIcon, MicrochipIcon } from '@/components/ui/icons'
import { useHello } from '@/lib/hello'
import { formatDuration } from '@/lib/format'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { WsError } from '@/lib/ws/errors'
import { useHealthPush } from '@/features/health/findings/push'
import { useFindingActions } from '@/features/health/findings/useFindingActions'
import { useHashAnchor } from '@/features/health/hooks'
import { Header } from '@/features/health/overview/Header'
import type { Origin } from '@/features/health/overview/Inspector'
import { keyOf } from '@/features/health/overview/resolved'
import { pageAt } from '@/features/health/pages'
import { HealthProvider, useHealthState } from '@/features/health/state'
import { DEFAULT_RANGE, exploredIn, explorerHref } from '@/features/health/trends/address'

const loadInspector = () => import('@/features/health/overview/Inspector')
const Inspector = dynamic(loadInspector, { ssr: false })
const Explorer = dynamic(() => import('@/features/health/trends/Explorer'), { ssr: false })

const TABS: LinkTab[] = [
  { href: '/health', label: 'Overview', icon: GaugeHighIcon, exact: true },
  { href: '/health/runtime', label: 'Runtime', icon: MicrochipIcon },
  { href: '/health/filesystem', label: 'Filesystem', icon: FolderTreeIcon },
  { href: '/health/storage', label: 'Storage', icon: HardDriveIcon },
  { href: '/health/database', label: 'Database', icon: DatabaseIcon },
  { href: '/health/activity', label: 'Activity', icon: ChartLineIcon },
]

// Something the address opens above the page (?finding=, ?trend=). Opening it is a step Back undoes; closing takes that step back,
// or only changes the address when the page was opened by the link itself.
const useStep = () => {
  const stepped = useRef(false)
  return {
    open: (href: string) => {
      stepped.current = true
      window.history.pushState(null, '', href)
    },
    change: (href: string) => window.history.replaceState(null, '', href),
    close: (href: string) => {
      if (stepped.current) window.history.back()
      else window.history.replaceState(null, '', href)
      stepped.current = false
    },
  }
}

const findingHref = (key: string | null) => {
  const url = new URL(window.location.href)
  if (key === null) url.searchParams.delete('finding')
  else url.searchParams.set('finding', key)
  return url.toString()
}

const Frame = ({ children }: { children: React.ReactNode }) => {
  const page = pageAt(usePathname() ?? '')
  const params = useSearchParams()
  const state = useHealthState(page)
  const hello = useHello()
  const { actions, dialog } = useFindingActions(state.health?.can_manage ?? false)

  const finding = useStep()
  const trend = useStep()
  const [origin, setOrigin] = useState<Origin | null>(null)
  const inspected = params.get('finding')
  const explored = exploredIn(params)
  const inspecting = inspected !== null && state.health !== undefined
  const raised = state.health?.findings.find(f => keyOf(f) === inspected)

  // The panel is a chunk of its own; with something to inspect it is fetched before anybody asks.
  const some = Boolean(state.lists?.attention.length)
  useEffect(() => {
    if (some) void loadInspector()
  }, [some])

  return (
    <HealthProvider
      value={{
        ...state,
        actions,
        inspect: (f, title) => {
          setOrigin(title && { rect: title.getBoundingClientRect(), fontSize: Number.parseFloat(getComputedStyle(title).fontSize), opener: title.closest('button') })
          finding.open(findingHref(keyOf(f)))
        },
        explore: key => trend.open(explorerHref(window.location.href, { trend: key, range: DEFAULT_RANGE, with: null })),
      }}>
      <div className="first:-mt-6">
        <div inert={inspecting}>
          <Header
            name={page?.name ?? null}
            headline={state.words}
            version={hello.data?.server.version ?? null}
            uptime={state.uptime === null ? null : formatDuration(Math.floor(state.uptime / 60) * 60)}
            live={state.live}
            note={state.note}
            dimmed={state.unreachable}
          />
          <LinkTabs tabs={TABS} className="mt-1 mb-5" />
          {state.failed && !state.unreachable ? (
            <Button size="sm" className="mb-7" onClick={() => void state.overview.refetch()} loading={state.overview.isFetching}>
              Try again
            </Button>
          ) : null}
          {children}
        </div>
        {inspecting && state.health ? (
          <Inspector
            key={inspected}
            cls={raised?.class ?? inspected.split('|')[0]}
            finding={raised}
            health={state.health}
            overview={state.overview.data}
            trends={state.trends}
            trendsPending={state.trendsPending}
            actions={actions}
            origin={origin}
            onClose={() => {
              setOrigin(null)
              finding.close(findingHref(null))
            }}
          />
        ) : null}
        {explored ? (
          <Explorer
            explored={explored}
            onChange={next => trend.change(explorerHref(window.location.href, next))}
            onClose={() => trend.close(explorerHref(window.location.href, null))}
          />
        ) : null}
        {dialog}
      </div>
    </HealthProvider>
  )
}

// Every health command needs admin.stats.view on the server; without it the page shows the denied state instead of a page of
// refusals. Every health view follows health.changed while mounted (findings/push.ts). The header, the tabs, the inspector and the
// trend explorer belong to all pages: they stay while the page below them changes.
export const HealthShell = ({ children }: { children: React.ReactNode }) => {
  const canView = useCan(STATS_VIEW)
  const pathname = usePathname() ?? ''
  useHealthPush(canView)
  useHashAnchor(pathname)
  if (!canView) return <ErrorState error={new WsError('denied', 'Health needs the "view stats" admin permission.')} />
  return (
    // The address says what is open above the page.
    <Suspense>
      <Frame>{children}</Frame>
    </Suspense>
  )
}
