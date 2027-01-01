'use client'

import React from 'react'
import dynamic from 'next/dynamic'
import { useWs } from '@/lib/query'
import { Disclosure, DetailSkeleton, PartPage } from '@/features/health/components'
import { amount, num, obj, pair, parts } from '@/features/health/read'
import { useMetric } from '@/features/health/state'

const load = () => import('@/features/health/details/Database')
const loading = () => <DetailSkeleton />
const Everything = dynamic(() => load().then(m => m.Everything), { ssr: false, loading })
const Tables = dynamic(() => load().then(m => m.Tables), { ssr: false, loading })
const Pool = dynamic(() => load().then(m => m.Pool), { ssr: false, loading })

export function DatabasePage() {
  const metric = useMetric()
  // The frame's own read of the same report (state.tsx).
  const report = useWs('stats.system.health', null, { staleTime: 30_000, retry: false })
  const pool = obj(obj(report.data?.stats).database)
  const deadlocks = metric('db', 'deadlocks')
  return (
    <PartPage href="/health/database">
      <Disclosure title="Every reading" summary={deadlocks === null ? null : deadlocks ? `${amount(deadlocks, 'deadlock')} in the last 24 hours` : 'No deadlock in the last 24 hours'}>
        <Everything />
      </Disclosure>
      <Disclosure title="Largest tables">
        <Tables />
      </Disclosure>
      <Disclosure
        title="Vaulthalla’s connection pool"
        summary={parts(pair(pool.in_use, pool.pool_size, ' of ') && `${pair(pool.in_use, pool.pool_size, ' of ')} in use`, num(pool.acquire_timeouts) ? `${amount(num(pool.acquire_timeouts), 'wait')} given up` : null)}>
        <Pool />
      </Disclosure>
    </PartPage>
  )
}
