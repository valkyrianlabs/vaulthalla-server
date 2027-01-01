'use client'

import React from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { DataTable } from '@/components/ui/DataTable'
import { EmptyState, QueryState } from '@/components/ui/State'
import { ArrowUpRightFromSquareIcon, BucketIcon } from '@/components/ui/icons'
import { formatDate, titleCase } from '@/lib/format'
import { useCurrentVault } from '@/features/vaults/VaultShell'
import { IdentityWarnings } from '@/features/vaults/identity/IdentityWarnings'

interface Binding {
  bucket_name: string
  bucket?: string
  vault_id: number
  mode?: string
  api_exclusive?: boolean
  created_at?: number | string | null
}

// Read-only: which S3 gateway buckets expose this vault. Binding and credentials are managed on /s3-gateway.
export const VaultGateway = () => {
  const vault = useCurrentVault()
  const canView = useCan({ permission: 'admin.s3_gateway.view' })
  const buckets = useWs('s3.gateway.buckets.list', null, {
    enabled: canView,
    retry: false,
    select: d => ((d.buckets ?? []) as unknown as Binding[]).filter(b => Number(b.vault_id) === vault.id),
  })
  const status = useWs('s3.gateway.status', null, { enabled: canView, retry: false })
  // The server's warning when a bound vault needs an identity check (design/core/identity-gates.md): shown here when
  // this vault is the protected one and a bucket reaches it.
  const warnings = useWs('s3.gateway.buckets.list', null, { enabled: canView, retry: false, select: d => d.warnings ?? [] })
  const shownWarnings = vault.identity_check?.required && buckets.data?.length ? warnings.data : null
  const running = status.data?.status?.running

  const manage = (
    <Button asChild variant="subtle">
      <Link href="/s3-gateway">
        <ArrowUpRightFromSquareIcon aria-hidden />
        Manage the S3 gateway
      </Link>
    </Button>
  )

  if (!canView)
    return (
      <div className="panel">
        <EmptyState title="You don’t have access to the S3 gateway" description="Your role doesn’t let you see it. Ask an administrator if you need it." />
      </div>
    )

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-sm text-fg-subtle">
          The S3 gateway lets programs such as aws, rclone and backup tools use a vault as if it were a bucket.
          {running === false ? ' The gateway is not running right now.' : ''}
        </p>
        {manage}
      </div>
      <IdentityWarnings warnings={shownWarnings} />
      <QueryState query={buckets}>
        {rows =>
          rows.length ? (
            <DataTable
              rows={rows}
              rowKey={b => b.bucket_name}
              columns={[
                { key: 'bucket', header: 'Bucket', cell: b => <span className="font-mono text-fg">{b.bucket_name || b.bucket}</span> },
                { key: 'mode', header: 'Mode', cell: b => <Badge tone="neutral">{titleCase(b.mode ?? 'local')}</Badge> },
                {
                  key: 'exclusive',
                  header: 'Access',
                  hideBelow: 'sm',
                  cell: b => <span className="text-fg-muted">{b.api_exclusive ? 'Only over S3' : 'Also in the console'}</span>,
                },
                { key: 'created', header: 'Opened', hideBelow: 'md', cell: b => <span className="text-fg-subtle tabular">{formatDate(b.created_at)}</span> },
              ]}
            />
          ) : (
            <div className="panel">
              <EmptyState
                icon={BucketIcon}
                title="No program can reach this vault over S3"
                description="Open it as a bucket on the S3 gateway page to use it with a backup tool or another program."
              />
            </div>
          )
        }
      </QueryState>
    </div>
  )
}
