'use client'

import React from 'react'
import dynamic from 'next/dynamic'
import { formatBytes } from '@/lib/format'
import { Disclosure, DetailSkeleton, PartPage } from '@/features/health/components'
import { amount, parts } from '@/features/health/read'
import { useMetric } from '@/features/health/state'

const load = () => import('@/features/health/details/Filesystem')
const loading = () => <DetailSkeleton />
const Operations = dynamic(() => load().then(m => m.Operations), { ssr: false, loading })
const Errors = dynamic(() => load().then(m => m.Errors), { ssr: false, loading })
const FsCache = dynamic(() => load().then(m => m.FsCache), { ssr: false, loading })
const PreviewCache = dynamic(() => load().then(m => m.PreviewCache), { ssr: false, loading })

export function FilesystemPage() {
  const metric = useMetric()
  const cached = (card: string) => {
    const used = metric(card, 'used')
    if (metric(card, 'requests') === 0) return 'Not used yet'
    return used === null ? null : `${formatBytes(used)} held`
  }
  return (
    <PartPage href="/health/filesystem">
      <Disclosure title="Every operation" summary={parts(amount(metric('fuse', 'ops'), 'call') && `${amount(metric('fuse', 'ops'), 'call')} since the server started`)}>
        <Operations />
      </Disclosure>
      <Disclosure title="Errors by kind" summary={metric('fuse', 'total_errors') === null ? null : `${amount(metric('fuse', 'total_errors'), 'call')} answered with an error since the server started`}>
        <Errors />
      </Disclosure>
      <Disclosure id="fs-cache" title="Filesystem cache" summary={cached('fs_cache')}>
        <FsCache />
      </Disclosure>
      <Disclosure id="http-cache" title="Preview cache" summary={cached('http_cache')}>
        <PreviewCache />
      </Disclosure>
    </PartPage>
  )
}
