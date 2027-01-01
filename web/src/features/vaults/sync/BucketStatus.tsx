'use client'

import React, { useState } from 'react'
import Link from 'next/link'
import { useWs, useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { StatusLine } from '@/components/ui/Notice'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { notify } from '@/components/ui/Toast'
import { formatBytes, formatDateTime, formatInt, formatRelative } from '@/lib/format'
import { files } from '@/features/vaults/progress/model'
import type { WsModels } from '@/util/generated/wsContract'

type Status = WsModels['SyncBucketStatus']
type Reason = Status['not_taken']['first'][number]['reason']

const WHY: Record<Reason, string> = {
  archived: 'Archived. It takes a restore with the provider first.',
  no_space: 'No room for it on this server.',
  budget: 'Larger than one sync may download (Request guardrails).',
  name: 'No file here can have that name.',
}
const PAGE = 100

// What there is to say about the vault's bucket: that another server writes to it too, and, for one that somebody can also change by
// hand (`readable`), what isn't the same there (docs/vaults/sync.md). Nothing: no panel.
const BucketStatus = ({ vault, readable }: { vault: { id: number; name: string }; readable: boolean }) => {
  const [offset, setOffset] = useState(0)
  const status = useWs('sync.bucket.get', { vault_id: vault.id, offset }, { retry: false, refetchInterval: 60_000 })
  const s = status.data
  if (!s) return null
  if (s.stopped_at) return <Stopped vault={vault} status={s} />
  if (!readable) return s.server_joined_at ? <Joined at={s.server_joined_at} /> : null
  if (!s.never_sent && !s.conflicts && !s.not_taken.files) return null
  return (
    <Panel title="Files that aren’t the same here and in the bucket" description={s.listed_at ? `As the bucket was listed ${formatRelative(s.listed_at)}.` : undefined}>
      <div className="space-y-4 text-sm" data-testid="bucket-status">
        {s.never_sent ?
          <p className="text-fg">
            {files(s.never_sent.files)} ({formatBytes(s.never_sent.bytes)}) {s.never_sent.files === 1 ? 'was' : 'were'} never sent to the bucket.{' '}
            {s.never_sent.files === 1 ? 'It is' : 'They are'} being uploaded now.
          </p>
        : null}
        {s.conflicts ?
          <p className="text-fg">
            {files(s.conflicts)} changed here and in the bucket, and {s.conflicts === 1 ? 'waits' : 'wait'} for you.{' '}
            <Link href="/sync-conflicts" className="text-accent-text hover:underline">
              Decide
            </Link>
          </p>
        : null}
        {s.not_taken.files ?
          <NotTaken status={s} offset={offset} onPage={setOffset} />
        : null}
      </div>
    </Panel>
  )
}

const Joined = ({ at }: { at: number }) => (
  <Panel title="Another server uses this vault, too">
    <p className="text-sm text-fg" data-testid="server-joined">
      It joined {formatRelative(at)}. What is changed or deleted there happens here as well. What it deletes goes to this server’s trash.
    </p>
  </Panel>
)

const NotTaken = ({ status, offset, onPage }: { status: Status; offset: number; onPage: (offset: number) => void }) => {
  const { files: total, bytes, first } = status.not_taken
  return (
    <section>
      <h3 className="font-medium text-fg">
        Not taken over from the bucket: {formatInt(total)} <span className="font-normal text-fg-subtle">({formatBytes(bytes)})</span>
      </h3>
      <p className="text-xs text-fg-subtle">They stay in the bucket as they are.</p>
      {status.names_hidden ?
        <p className="mt-1.5 text-xs text-fg-subtle">Open the vault to see their names.</p>
      : <ul className="mt-1.5 max-h-72 divide-y divide-line/60 overflow-y-auto rounded-control border border-line">
          {first.map(item => (
            <li key={item.path} className="px-3 py-1.5">
              <div className="flex items-baseline justify-between gap-4">
                <span className="min-w-0 truncate text-fg" title={item.path}>
                  {item.path}
                </span>
                <span className="shrink-0 text-xs text-fg-subtle tabular">{formatBytes(item.bytes)}</span>
              </div>
              <p className="text-xs text-fg-subtle">{WHY[item.reason] ?? item.reason}</p>
            </li>
          ))}
        </ul>}
      {!status.names_hidden && total > PAGE ?
        <div className="mt-2 flex items-center gap-2 text-xs text-fg-subtle">
          <span className="mr-auto tabular">
            {formatInt(offset + 1)} to {formatInt(offset + first.length)} of {formatInt(total)}
          </span>
          <Button size="sm" variant="ghost" disabled={!offset} onClick={() => onPage(Math.max(0, offset - PAGE))}>
            Back
          </Button>
          <Button size="sm" variant="ghost" disabled={offset + first.length >= total} onClick={() => onPage(offset + PAGE)}>
            More
          </Button>
        </div>
      : null}
    </section>
  )
}

// What only the bucket had. It comes before the choice: nothing here can send it again.
const Lost = ({ lost }: { lost: NonNullable<Status['lost']> }) => (
  <section className="rounded-control border border-danger-line bg-danger-soft p-3" data-testid="bucket-lost">
    <h3 className="flex items-center gap-2 font-medium text-danger">
      <StatusIcon tone="danger" className="size-4" />
      Lost: {files(lost.files)} <span className="font-normal">({formatBytes(lost.bytes)})</span>
    </h3>
    <p className="mt-0.5 text-fg">
      {lost.files === 1 ? 'It was' : 'They were'} only in this bucket, not on this server. Uploading everything again doesn’t bring{' '}
      {lost.files === 1 ? 'it' : 'them'} back. If the provider kept versions, or you have another copy of the bucket, put{' '}
      {lost.files === 1 ? 'it' : 'them'} back there first.
    </p>
    {lost.first.length ?
      <ul className="mt-2 max-h-48 divide-y divide-line/60 overflow-y-auto rounded-control border border-line bg-surface-1">
        {lost.first.map(file => (
          <li key={file.path} className="flex items-baseline justify-between gap-4 px-3 py-1.5">
            <span className="min-w-0 truncate text-fg" title={file.path}>
              {file.path}
            </span>
            <span className="shrink-0 text-xs text-fg-subtle tabular">{formatBytes(file.bytes)}</span>
          </li>
        ))}
      </ul>
    : <p className="mt-1 text-xs text-fg-subtle">Open the vault to see their names.</p>}
    {lost.first.length && lost.first.length < lost.files ?
      <p className="mt-1 text-xs text-fg-subtle">and {formatInt(lost.files - lost.first.length)} more</p>
    : null}
  </section>
)

const Stopped = ({ vault, status }: { vault: { id: number; name: string }; status: Status }) => {
  const [asking, setAsking] = useState(false)
  const resend = useWsMutation('sync.bucket.resend', {
    invalidates: ['sync.bucket.get', 'sync.parity.get', 'stats.vault.sync'],
    onSuccess: () => {
      setAsking(false)
      notify.success('Everything is being uploaded again')
    },
  })
  return (
    <Panel title="This isn’t the bucket the vault knew">
      <div className="space-y-3 text-sm" data-testid="bucket-stopped">
        <p className="text-fg">
          Files that were in “{status.bucket}” are gone, and Vaulthalla’s own index with them. Syncing stopped{' '}
          {status.stopped_at ? formatDateTime(status.stopped_at) : ''}. Nothing was removed on this server.
        </p>
        {status.lost?.files ?
          <Lost lost={status.lost} />
        : null}
        <p className="text-fg-muted">
          If the bucket was emptied or made anew on purpose, upload everything again. If the vault should be on this server only, disconnect the bucket.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => setAsking(true)}>
            Upload everything again…
          </Button>
          <Button asChild>
            <Link href={`/vaults/${vault.id}/settings`}>Disconnect the bucket…</Link>
          </Button>
        </div>
      </div>
      {asking ?
        <Dialog open onOpenChange={open => !open && setAsking(false)}>
          <DialogContent
            title="Upload everything again?"
            footer={
              <>
                <Button variant="ghost" onClick={() => setAsking(false)}>
                  Cancel
                </Button>
                <Button variant="primary" loading={resend.isPending} onClick={() => resend.mutate({ vault_id: vault.id, bucket: status.bucket })}>
                  Upload everything
                </Button>
              </>
            }>
            <div className="space-y-3 text-sm text-fg-muted">
              <p>
                Every file of “{vault.name}” on this server goes to “{status.bucket}”
                {status.to_send ? `: up to ${files(status.to_send.files)}, ${formatBytes(status.to_send.bytes)}` : ''}. The provider may charge for the
                requests and the storage.
              </p>
              <p>
                What is in the bucket already stays
                {status.readable ? ', and is taken over where this server has no file of that name' : '. Files of this vault that are still there aren’t sent again'}.
              </p>
              {status.lost?.files ?
                <StatusLine tone="danger">
                  {files(status.lost.files)} {status.lost.files === 1 ? 'was' : 'were'} only in the bucket and {status.lost.files === 1 ? 'stays' : 'stay'} lost.
                </StatusLine>
              : null}
              <InlineError error={resend.error} />
            </div>
          </DialogContent>
        </Dialog>
      : null}
    </Panel>
  )
}

export default BucketStatus
