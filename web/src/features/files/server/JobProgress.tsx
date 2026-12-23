'use client'

import React, { useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { formatBytes, formatDateTime, formatRelative } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Meter } from '@/components/ui/Stat'
import { notify } from '@/components/ui/Toast'
import { files, jobRatio, jobTitle, running, type LocalJob } from '@/models/localSpace'

// The vault's job, asked for while it runs.
export const useLocalJob = (vaultId: number, enabled = true) =>
  useWs(
    'fs.local.job.get',
    { vault_id: vaultId },
    { select: data => data.job, enabled, staleTime: 0, refetchInterval: query => (running(query.state.data?.job) ? 1500 : false) },
  )

export const stopLocalJob = async (vaultId: number, id: number) => {
  try {
    await api.send('fs.local.job.stop', { vault_id: vaultId, id })
  } catch (error) {
    notify.error(error, 'Could not stop it')
  }
  await invalidate('fs.local.job.get')
}

export const JobProgress = ({ vaultId, job, canStop, onStop, note }: {
  vaultId: number
  job: LocalJob
  canStop: boolean
  onStop?: () => void
  note?: React.ReactNode
}) => {
  const [asked, setAsked] = useState(false)
  const stopping = asked || job.stopping
  return (
    <div className="rounded-card border-line bg-surface-1 border p-3.5 text-sm" role="status" data-testid="local-job">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-fg font-medium break-words">{jobTitle(job)}</p>
          <p className="text-fg-subtle text-xs">
            Started by {job.started_by}{' '}
            <span title={formatDateTime(job.started_at)}>{formatRelative(job.started_at)}</span>
          </p>
        </div>
        {canStop ?
          <Button
            size="sm"
            variant="secondary"
            disabled={stopping}
            onClick={() => {
              setAsked(true)
              onStop?.()
              void stopLocalJob(vaultId, job.id)
            }}>
            Stop
          </Button>
        : null}
      </div>
      <Meter className="mt-3" ratio={jobRatio(job)} label="Progress" />
      <p className="text-fg-subtle tabular mt-1.5 text-xs">
        {job.done.files.toLocaleString('en-US')} of {files(job.total.files)} · {formatBytes(job.done.bytes)} of {formatBytes(job.total.bytes)}
      </p>
      {stopping ? <p className="text-fg-muted mt-1.5 text-xs">Stopping after the file it is at.</p> : note ? <p className="text-fg-subtle mt-1.5 text-xs">{note}</p> : null}
    </div>
  )
}

export const Stays = ({ groups, className }: { groups: { key: string; text: string; files: number; bytes: number; paths?: string[] }[]; className?: string }) => (
  <ul className={className ?? 'space-y-1.5'}>
    {groups.map(group => (
      <li key={group.key} className="flex items-baseline justify-between gap-4 text-sm">
        <span className="text-fg-muted min-w-0">
          {group.text}
          {group.paths?.length === 1 ? <span className="text-fg-subtle block truncate text-xs" title={group.paths[0]}>{group.paths[0]}</span> : null}
        </span>
        <span className="text-fg-subtle tabular shrink-0 text-xs">
          {files(group.files)} · {formatBytes(group.bytes)}
        </span>
      </li>
    ))}
  </ul>
)
