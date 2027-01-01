'use client'

import React from 'react'
import Link from 'next/link'
import { useBuckets } from '@/features/vaults/buckets/hooks'
import { BucketStateBadge } from '@/features/vaults/buckets/parts'
import { LastSync } from '@/features/vaults/buckets/BucketCard'
import { StatusLine } from '@/components/ui/Notice'
import { bucketError, fillPercent, fillRatio, lackingFiles } from '@/models/bucketRules'

// The buckets of a vault that has several, each with its own last sync: the vault's one status can't say which is behind.
const BucketSyncList = ({ vaultId }: { vaultId: number }) => {
  const buckets = useBuckets(vaultId)
  if (!buckets.data?.length) return null
  return (
    <div data-testid="bucket-sync-list">
      <h3 className="mb-2 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">Buckets</h3>
      <ul className="divide-y divide-line/60 rounded-control border border-line">
        {buckets.data.map(bucket => {
          const failure = bucketError(bucket)
          return (
            <li key={bucket.id} className="px-3 py-2 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="min-w-0 truncate font-mono text-xs text-fg">{bucket.bucket}</span>
                <BucketStateBadge bucket={bucket} />
              </div>
              <p className="mt-0.5 text-xs text-fg-subtle">
                Last sync: <LastSync bucket={bucket} />
                {bucket.fill && lackingFiles(bucket.fill) ? ` · holds ${fillPercent(fillRatio(bucket.fill))}` : ''}
              </p>
              {failure ? <StatusLine tone="danger" className="mt-0.5 text-xs break-words">{failure}</StatusLine> : null}
            </li>
          )
        })}
      </ul>
      <Link href={`/vaults/${vaultId}/settings#remote-storage`} className="mt-2 inline-block text-xs text-accent-text hover:underline">
        Manage buckets
      </Link>
    </div>
  )
}

export default BucketSyncList
