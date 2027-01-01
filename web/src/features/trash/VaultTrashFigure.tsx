'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { formatBytes, formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Readings, type Reading } from '@/features/health/Readings'
import { emptyTrash } from '@/features/trash/emptyTrash'
import { keepText } from '@/models/trash'

// What a vault's trash takes, beside the vault's size and not in it: in the storage details of the vault's page.
export default function VaultTrashFigure({ vault }: { vault: { id: number; name: string } }) {
  const { data, isPending } = useWs('trash.list', { vault_id: vault.id, limit: 1 }, { retry: false, refetchInterval: 60_000, select: d => d.trash })
  if (isPending) return <div aria-hidden className="skeleton h-28 rounded-control" />
  if (!data) return null
  const items: (Reading | false)[] = [
    { label: 'In the trash', value: `${formatInt(data.files)} ${data.files === 1 ? 'file' : 'files'}`, note: data.keep.managed_by ? null : `kept for ${keepText(data.keep.seconds)}` },
    { label: 'Trash on this server', value: formatBytes(data.here_bytes - (data.undecided_bytes ?? 0)), note: data.keep.limit_bytes ? `of at most ${formatBytes(data.keep.limit_bytes)}` : null },
    !!data.undecided_bytes && { label: 'Waits for a decision', value: formatBytes(data.undecided_bytes), note: 'freed when the room is needed' },
    !!data.bucket_bytes && { label: 'Trash in buckets', value: formatBytes(data.bucket_bytes), note: 'your provider bills it' },
  ]
  return (
    <div className="space-y-3" data-testid="vault-trash">
      <Readings className="sm:grid-cols-1 xl:grid-cols-1" items={items.filter(i => i !== false)} />
      {data.files && !data.keep.managed_by ?
        <Button size="sm" variant="secondary" onClick={() => void emptyTrash([vault])}>
          Empty the trash
        </Button>
      : null}
    </div>
  )
}
