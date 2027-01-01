'use client'

// A vault's page: one line that answers whether anything is wrong, what Health found about it, a row for each thing that matters,
// and the trends behind a fold. A row opens beside the page with the reasons, what to try, where to do it and every figure.

import React, { useEffect, useState } from 'react'
import dynamic from 'next/dynamic'
import { useSearchParams } from 'next/navigation'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { EmptyState } from '@/components/ui/State'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { HEALTH_TONE } from '@/components/ui/healthState'
import { ArrowsRotateIcon, CircleDottedIcon, HardDriveIcon, LockIcon, SackDollarIcon, ShareNodesIcon, ShieldHalvedIcon, WavePulseIcon } from '@/components/ui/icons'
import { hrefWith, originOf, useStep, type Origin } from '@/features/health/beside'
import { useFindingActions } from '@/features/health/findings/useFindingActions'
import { CheckLine, CheckList, DaySparkline } from '@/features/health/overview/CheckLine'
import type { Headline } from '@/features/health/overview/checks'
import { FindingList } from '@/features/health/overview/FindingList'
import { LiveMarker } from '@/features/health/overview/LiveMarker'
import { keyOf } from '@/features/health/overview/resolved'
import { useCurrentVault } from '@/features/vaults/VaultShell'
import { CHECK_IDS, CHECK_NAME, CHECK_TREND, type VaultCheckId } from '@/features/vaults/overview/checks'
import { useHeaderSettled } from '@/features/vaults/overview/settled'
import { TrendsFold } from '@/features/vaults/overview/TrendsFold'
import { useVaultState } from '@/features/vaults/overview/useReadings'

const loadCheck = () => import('@/features/vaults/overview/CheckPanel')
const CheckPanel = dynamic(loadCheck, { ssr: false })
const FindingPanel = dynamic(() => import('@/features/vaults/overview/FindingPanel'), { ssr: false })

const ICON: Record<VaultCheckId, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  sync: ArrowsRotateIcon,
  storage: HardDriveIcon,
  activity: WavePulseIcon,
  protection: ShieldHalvedIcon,
  shares: ShareNodesIcon,
  cost: SackDollarIcon,
}

// null: not known yet. It keeps its height whatever it says.
const Answer = ({ headline, live, note }: { headline: Headline | null; live: boolean; note: string | null }) => (
  <div data-testid="vault-answer" data-state={headline?.state ?? 'loading'}>
    <div className="flex items-center gap-3">
      {headline ? (
        <span key={headline.state} className="shrink-0 animate-pop-in">
          {headline.state === 'idle' ? <CircleDottedIcon aria-hidden className="size-6" /> : <StatusIcon tone={HEALTH_TONE[headline.state]} className="size-6" />}
        </span>
      ) : (
        <span aria-hidden className="skeleton size-6 shrink-0 rounded-full" />
      )}
      <h2 className="min-h-8 min-w-0 text-2xl font-semibold tracking-tight text-fg">
        {headline ? (
          <span key={headline.title} className="animate-fade-in">
            {headline.title}
          </span>
        ) : (
          <>
            <span className="sr-only">Loading</span>
            <span aria-hidden className="skeleton block h-8 w-56" />
          </>
        )}
      </h2>
    </div>
    <div className="mt-1 flex min-h-5 flex-wrap items-center gap-x-5 gap-y-1 pl-9 text-sm text-fg-muted">
      {headline?.detail ? <span className="min-w-0 break-words">{headline.detail}</span> : null}
      <LiveMarker live={live} note={note} />
    </div>
  </div>
)

const SPARK = 'w-20 @4xl:w-[132px]'

export const VaultOverview = () => {
  const vault = useCurrentVault()
  const state = useVaultState(vault)
  const settled = useHeaderSettled(vault)
  const { actions, dialog } = useFindingActions(state.health?.can_manage ?? false)

  const params = useSearchParams()
  const step = useStep()
  const [origin, setOrigin] = useState<Origin | null>(null)
  const stands = settled && state.stands
  const inspected = stands && state.health ? params.get('finding') : null
  const wanted = params.get('check')
  const opened = stands && !inspected ? state.rows.find(r => r.id === wanted) : undefined
  const open = (href: string, title: HTMLElement | null) => {
    setOrigin(originOf(title))
    step.open(href)
  }
  const close = (name: string) => {
    setOrigin(null)
    step.close(hrefWith(name, null))
  }

  // The details are a chunk of their own, fetched before anybody asks.
  useEffect(() => {
    if (stands) void loadCheck()
  }, [stands])

  // How high the header is isn't known: whatever stood here now would be pushed down.
  if (!settled) return <div key="header" aria-busy />
  // The places, until it is known what there is to show: none of it can be pressed, and none of it moves.
  if (!stands)
    return (
      <div key="places" aria-busy className="space-y-7" data-testid="vault-places">
        <Answer headline={null} live={false} note={null} />
        <CheckList id="vault-checks" title="Checks" busy>
          {CHECK_IDS.map(id => (
            <CheckLine key={id} id={id} icon={ICON[id]} name={CHECK_NAME[id]} row={undefined} trend={CHECK_TREND[id] ? 'pending' : null} stale={false} />
          ))}
        </CheckList>
      </div>
    )
  if (state.refused)
    return <EmptyState icon={LockIcon} title="You don’t have access to this" description="Your role can’t read the statistics of this vault. Ask an administrator if you think it should." />

  const day = state.trends.data
  return (
    <>
      <div key="page" inert={inspected !== null || opened !== undefined} className="space-y-7" data-testid="vault-overview">
        <Answer headline={state.headline} live={state.live} note={state.lastRead && `Last reading ${state.lastRead}`} />
        <FindingList
          attention={state.attention}
          resolved={state.resolved}
          dropResolved={state.dropResolved}
          asOf={state.unreachable ? state.lastRead : null}
          actions={actions}
          inspect={(finding, title) => open(hrefWith('finding', keyOf(finding)), title)}
        />
        <div>
          <CheckList id="vault-checks" title="Checks" busy={state.headline === null}>
            {state.rows.map(({ id, row }) => {
              const found = CHECK_TREND[id] && (id !== 'sync' || vault.type === 's3') ? day?.series.get(CHECK_TREND[id]) : undefined
              return (
                <CheckLine
                  key={id}
                  id={id}
                  icon={ICON[id]}
                  name={CHECK_NAME[id]}
                  row={row}
                  onOpen={row && (title => open(hrefWith('check', id), title))}
                  stale={state.unreachable}
                  trend={
                    found && day && found.points.length > 1 ? <DaySparkline trend={found} until={day.until} live={state.live} className={cn(SPARK, state.unreachable && 'text-fg-faint')} />
                    : CHECK_TREND[id] && state.trends.isPending && !state.unreachable ? 'pending'
                    : null
                  }
                />
              )
            })}
          </CheckList>
          {state.rows.some(r => r.row?.failed) && !state.unreachable ? (
            <Button size="sm" className="mt-3 ml-2 sm:ml-3" onClick={state.retry}>
              Try again
            </Button>
          ) : null}
        </div>
        <TrendsFold vault={vault} />
      </div>
      {opened?.row ? <CheckPanel key={opened.id} vault={vault} row={opened.row} state={state} origin={origin} onClose={() => close('check')} /> : null}
      {inspected !== null && state.health ? <FindingPanel key={inspected} name={inspected} finding={state.raised(inspected)} health={state.health} actions={actions} origin={origin} onClose={() => close('finding')} /> : null}
      {dialog}
    </>
  )
}
