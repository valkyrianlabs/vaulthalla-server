'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { formatDateTime } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { DownloadIcon } from '@/components/ui/icons'
import { EmptyState, QueryState } from '@/components/ui/State'
import { TRANSFER_STATE, percentOf, progressText, reasonText, whoOf, type Transfer } from '@/features/transfers/model'

const Row = ({ transfer: t }: { transfer: Transfer }) => {
  const { label, tone } = TRANSFER_STATE[t.state]
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 truncate text-sm font-medium text-fg">{whoOf(t)}</span>
        <Badge tone={tone} dot>
          {label}
        </Badge>
      </div>
      <p className="mt-1 text-[13px] text-fg-muted tabular">{progressText(t)}</p>
      {t.state === 'complete' ? null : (
        <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3" role="progressbar" aria-label={`Sent to ${whoOf(t)}`} aria-valuenow={percentOf(t)} aria-valuemin={0} aria-valuemax={100}>
          <div className={t.state === 'running' ? 'h-full rounded-full bg-accent transition-[width]' : 'h-full rounded-full bg-warn'} style={{ width: `${percentOf(t)}%` }} />
        </div>
      )}
      {t.state === 'interrupted' ? <p className="mt-1.5 text-xs text-fg-subtle">{reasonText(t)}</p> : null}
      <p className="mt-1.5 truncate text-xs text-fg-faint" title={t.name}>
        {t.name} · started {formatDateTime(t.started_at)}
        {t.resumes ? ` · went on ${t.resumes === 1 ? 'once' : `${t.resumes} times`}` : ''}
      </p>
    </li>
  )
}

// Every download of one link or gift: who, how much of it, and why it stopped.
export const TransfersDialog = ({ id, name, onClose }: { id: string; name: string; onClose: () => void }) => {
  const query = useWs('share.transfer.list', { share_id: id }, { staleTime: 0, refetchInterval: q => (q.state.data?.transfers.some(t => t.state === 'running') ? 3_000 : 30_000) })
  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        size="lg"
        title={`Downloads of “${name}”`}
        description="Complete means that every byte was sent. A download that was interrupted goes on where it stopped, as long as the link works.">
        <QueryState query={query}>
          {({ transfers }) =>
            transfers.length ? (
              <ul className="panel divide-y divide-line/60">
                {transfers.map(t => (
                  <Row key={t.id} transfer={t} />
                ))}
              </ul>
            ) : (
              <EmptyState icon={DownloadIcon} title="Nobody has downloaded it yet." />
            )
          }
        </QueryState>
      </DialogContent>
    </Dialog>
  )
}
