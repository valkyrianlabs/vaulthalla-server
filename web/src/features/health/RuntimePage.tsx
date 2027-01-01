'use client'

import React from 'react'
import dynamic from 'next/dynamic'
import { useWs } from '@/lib/query'
import { formatInt } from '@/lib/format'
import { Disclosure, DetailSkeleton, PartPage } from '@/features/health/components'
import { metricOf } from '@/features/health/model'
import { amount, bool, num, obj, parts } from '@/features/health/read'
import { useHealth, useMetric } from '@/features/health/state'

const load = () => import('@/features/health/details/Runtime')
const loading = () => <DetailSkeleton />
const Services = dynamic(() => load().then(m => m.Services), { ssr: false, loading })
const Components = dynamic(() => load().then(m => m.Components), { ssr: false, loading })
const Pools = dynamic(() => load().then(m => m.Pools), { ssr: false, loading })
const Sessions = dynamic(() => load().then(m => m.Sessions), { ssr: false, loading })
const Gateway = dynamic(() => load().then(m => m.Gateway), { ssr: false, loading })

export function RuntimePage() {
  const { overview } = useHealth()
  const metric = useMetric()
  // The frame's own read of the same report (state.tsx).
  const report = useWs('stats.system.health', null, { staleTime: 30_000, retry: false })
  const gateway = obj(obj(report.data?.stats).s3_gateway)
  const ready = (key: string) => {
    const said = /^(\d+)\s*\/\s*(\d+)$/.exec(metricOf(overview.data?.cards.find(c => c.id === 'system.health'), key)?.value ?? '')
    return said && `${said[1]} of ${said[2]}`
  }
  const [services, components] = [ready('services'), ready('deps')]
  const sessions = num(gateway.active_sessions)
  return (
    <PartPage href="/health/runtime">
      <Disclosure title="All services" summary={services && `${services} running`}>
        <Services />
      </Disclosure>
      <Disclosure title="Components and protocols" summary={components && `${components} components ready`}>
        <Components />
      </Disclosure>
      <Disclosure id="thread-pools" title="Worker pools" summary={parts(amount(metric('threadpools', 'pools'), 'pool'), amount(metric('threadpools', 'workers'), 'worker'))}>
        <Pools />
      </Disclosure>
      <Disclosure
        id="connections"
        title="Open sessions"
        summary={parts(
          amount(metric('connections', 'human'), 'person', 'people'),
          amount(metric('connections', 'share') || null, 'share visitor'),
          amount(metric('connections', 'device') || null, 'device'),
        )}>
        <Sessions />
      </Disclosure>
      {bool(gateway.configured) ? (
        <Disclosure title="S3 gateway" summary={parts(bool(gateway.ready) ? 'Ready' : bool(gateway.ready) === false && 'Not ready', sessions !== null && `${formatInt(sessions)} open ${sessions === 1 ? 'session' : 'sessions'}`)}>
          <Gateway />
        </Disclosure>
      ) : null}
    </PartPage>
  )
}
