'use client'

import React from 'react'
import dynamic from 'next/dynamic'
import { Disclosure, DetailSkeleton, PartPage } from '@/features/health/components'
import { amount } from '@/features/health/read'
import { useHealth, useMetric } from '@/features/health/state'

const load = () => import('@/features/health/details/Activity')
const loading = () => <DetailSkeleton />
const Failures = dynamic(() => load().then(m => m.Failures), { ssr: false, loading })
const Kinds = dynamic(() => load().then(m => m.Kinds), { ssr: false, loading })
const Uploads = dynamic(() => load().then(m => m.Uploads), { ssr: false, loading })
const TrendList = dynamic(() => load().then(m => m.TrendList), { ssr: false, loading })

export function ActivityPage() {
  const { trends, lists } = useHealth()
  const metric = useMetric()
  const [failed, uploads] = [metric('operations', 'failed_24h'), metric('operations', 'active_uploads')]
  return (
    <PartPage href="/health/activity">
      <Disclosure
        id="failure"
        title="Failed and cancelled operations"
        // They are what the finding is about.
        open={lists?.attention.some(f => f.class === 'system.operations.failed_recent')}
        summary={failed === null ? null : failed ? `${amount(failed, 'operation')} failed in the last 24 hours` : 'None failed in the last 24 hours'}>
        <Failures />
      </Disclosure>
      <Disclosure title="Operations by kind and result">
        <Kinds />
      </Disclosure>
      <Disclosure title="Uploads through share links" summary={uploads === null ? null : uploads ? `${amount(uploads, 'upload')} running` : 'None running'}>
        <Uploads />
      </Disclosure>
      <Disclosure id="trends" title="Every trend" summary={trends?.series.size ? `${trends.series.size} recorded` : null}>
        <TrendList />
      </Disclosure>
    </PartPage>
  )
}
