'use client'

import React from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { formatBytes, formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { QueryState } from '@/components/ui/State'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Readings } from '@/features/health/components'
import { Notice } from '@/features/recovery/shared'
import { emptyTrash, filesText } from '@/features/trash/emptyTrash'
import { keepText, type TrashServer } from '@/models/trash'

type VaultTrash = TrashServer['vaults'][number]

const right = { className: 'text-right', headerClassName: 'text-right' }
const columns: Column<VaultTrash>[] = [
  {
    key: 'name',
    header: 'Vault',
    cell: v => (
      <>
        <Link href={`/vaults/${v.vault_id}`} className="text-fg hover:text-accent-text font-medium">
          {v.name}
        </Link>
        {v.bucket_bytes ? <span className="block text-xs text-fg-subtle sm:hidden">and {formatBytes(v.bucket_bytes)} in its bucket</span> : null}
      </>
    ),
    sortValue: v => v.name,
  },
  { key: 'files', header: 'Files', cell: v => <span className="tabular">{formatInt(v.files)}</span>, sortValue: v => v.files, hideBelow: 'sm', ...right },
  { key: 'here', header: 'On this server', cell: v => <span className="tabular">{formatBytes(v.here_bytes)}</span>, sortValue: v => v.here_bytes, ...right },
  {
    key: 'buckets',
    header: 'In buckets',
    cell: v => <span className="tabular">{v.bucket_bytes ? formatBytes(v.bucket_bytes) : <span className="text-fg-faint">—</span>}</span>,
    sortValue: v => v.bucket_bytes,
    hideBelow: 'sm',
    ...right,
  },
  {
    key: 'keep',
    header: 'Kept for',
    cell: v => <span className="text-fg-muted">{v.managed ? 'as its own server says' : keepText(v.keep_seconds)}</span>,
    hideBelow: 'md',
  },
  {
    key: 'empty',
    header: '',
    cell: v =>
      v.managed ? null : (
        <Button size="sm" variant="secondary" aria-label={`Empty the trash of ${v.name}`} onClick={() => void emptyTrash([{ id: v.vault_id, name: v.name }])}>
          Empty
        </Button>
      ),
    ...right,
  },
]

// Health → Storage: this server's disk, and beside it what the trash takes of it and of the buckets, never as a part of
// "used" that nobody names.
export default function ServerTrash() {
  const query = useWs('trash.server.get', {}, { retry: false, refetchInterval: 30_000, select: d => d.server })
  return (
    <QueryState query={query}>
      {s => {
        const own = s.vaults.filter(v => !v.managed)
        return (
          <div className="space-y-4" data-testid="server-trash">
            {s.disk?.warning ?
              <Notice tone="warn" icon={TriangleExclamationIcon}>
                {s.disk.warning}
                {s.disk.low ? ` The oldest files leave the trash early until ${formatBytes(s.disk.low_below_bytes)} are free again.` : null}
              </Notice>
            : null}
            <Readings
              items={[
                { label: 'Used without the trash', value: s.disk ? formatBytes(Math.max(0, s.disk.used_bytes - s.here_bytes)) : null, note: s.disk ? `now, of ${formatBytes(s.disk.size_bytes)}` : null },
                { label: 'Trash on this server', value: formatBytes(s.here_bytes - (s.undecided_bytes ?? 0)), note: s.limit_bytes ? `now, of at most ${formatBytes(s.limit_bytes)}` : 'now, no size limit' },
                ...(s.undecided_bytes ? [{ label: 'Waits for a decision', value: formatBytes(s.undecided_bytes), note: 'freed when the room is needed' }] : []),
                { label: 'Trash in buckets', value: formatBytes(s.bucket_bytes), note: s.bucket_bytes ? 'now, your provider bills it' : 'now' },
                { label: 'Files in the trash', value: formatInt(s.files), note: `each kept for ${keepText(s.keep_seconds)}` },
                { label: 'Free on the disk', value: s.disk ? formatBytes(s.disk.free_bytes) : null, note: 'now' },
              ]}
            />
            <DataTable rows={s.vaults} columns={columns} rowKey={v => String(v.vault_id)} empty="The trash of every vault is empty." />
            <div className="flex flex-wrap items-center gap-3">
              {own.length > 1 ?
                <Button variant="secondary" size="sm" onClick={() => void emptyTrash(own.map(v => ({ id: v.vault_id, name: v.name })))}>
                  Empty all ({filesText(own.reduce((n, v) => n + v.files, 0))})
                </Button>
              : null}
              <Link href="/settings/storage#trash" className="text-accent-text text-sm hover:underline">
                Time and size limit
              </Link>
            </div>
          </div>
        )
      }}
    </QueryState>
  )
}
