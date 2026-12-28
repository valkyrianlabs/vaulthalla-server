'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { formatBytes, formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Metric, MetricGrid } from '@/features/vaults/overview/blocks'
import { emptyTrash } from '@/features/trash/emptyTrash'
import { keepText } from '@/models/trash'

// The vault's overview: what its trash takes, beside the vault's size and not in it.
export default function VaultTrashFigure({ vault }: { vault: { id: number; name: string } }) {
  const { data } = useWs('trash.list', { vault_id: vault.id, limit: 1 }, { retry: false, refetchInterval: 60_000, select: d => d.trash })
  if (!data) return null
  return (
    <div className="border-line mt-4 space-y-3 border-t pt-4" data-testid="vault-trash">
      <MetricGrid>
        <Metric label="In the trash" value={formatInt(data.files)} hint={data.keep.managed_by ? undefined : `kept for ${keepText(data.keep.seconds)}`} />
        <Metric label="Trash on this server" value={formatBytes(data.here_bytes - (data.undecided_bytes ?? 0))} hint={data.keep.limit_bytes ? `of at most ${formatBytes(data.keep.limit_bytes)}` : undefined} />
        {data.undecided_bytes ?
          <Metric label="Waits for a decision" value={formatBytes(data.undecided_bytes)} hint="freed when the room is needed" />
        : null}
        {data.bucket_bytes ?
          <Metric label="Trash in buckets" value={formatBytes(data.bucket_bytes)} hint="your provider bills it" />
        : null}
      </MetricGrid>
      {data.files && !data.keep.managed_by ?
        <Button size="sm" variant="secondary" onClick={() => void emptyTrash([vault])}>
          Empty the trash
        </Button>
      : null}
    </div>
  )
}
