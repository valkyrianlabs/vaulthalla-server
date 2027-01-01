'use client'

import React, { useState } from 'react'
import Link from 'next/link'
import { api } from '@/lib/session'
import { formatDateTime, formatInt, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { confirm } from '@/components/ui/Confirm'
import { Meter } from '@/components/ui/Stat'
import { notify } from '@/components/ui/Toast'
import { StatusLine } from '@/components/ui/Notice'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { cn } from '@/util/cn'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import type { ProviderCredential, VaultDetail } from '@/features/vaults/model'
import { bucketProvider, refreshBuckets } from '@/features/vaults/buckets/hooks'
import { BucketRefusal, BucketStateBadge, filesText, tierLabel } from '@/features/vaults/buckets/parts'
import {
  accessLabel,
  accessSetBy,
  accessText,
  bucketError,
  fillPercent,
  fillRatio,
  heldFiles,
  lackingFiles,
  lastSync,
  readOrderLabel,
} from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'

// One bucket of a vault: what it is, what it holds and lacks, how its last sync went, and what can be done with it.
const BucketCard = ({
  vault,
  bucket,
  several,
  locked,
  credentials,
  canManage,
  onSettings,
  onRemove,
}: {
  vault: VaultDetail
  bucket: Bucket
  several: boolean
  locked: boolean // an attach, a detach or a removal is unfinished
  credentials: ProviderCredential[] | undefined
  canManage: boolean
  onSettings: () => void
  onRemove: () => void
}) => {
  const [busy, setBusy] = useState<null | 'pause' | 'sync'>(null)
  const [error, setError] = useState<unknown>(null)
  const provider = bucketProvider(bucket, credentials)
  const credential = credentials?.find(c => c.api_key_id === bucket.api_key_id)
  const paused = bucket.state === 'paused'
  const failure = bucketError(bucket)

  const run = async (kind: NonNullable<typeof busy>, fn: () => Promise<string>) => {
    setBusy(kind)
    setError(null)
    try {
      const done = await fn()
      await refreshBuckets()
      notify.success(done, bucket.bucket)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(null)
    }
  }

  const setPaused = async (next: boolean) => {
    if (next) {
      const ok = await confirm({
        title: `Pause ${bucket.bucket}?`,
        description:
          several ?
            'Nothing is sent to it or read from it until you resume. Uploads and deletes wait, and files are read from this server or the vault’s other buckets. Health shows this server as degraded meanwhile.'
          : 'Nothing is sent to it or read from it until you resume. Uploads and deletes wait. Files that aren’t on this server can’t be opened. Health shows this server as degraded meanwhile.',
        confirmLabel: 'Pause',
        tone: 'primary',
      })
      if (!ok) return
    }
    void run('pause', async () => {
      await api.send('vault.remote.set', { vault_id: vault.id, remote_id: bucket.id, paused: next })
      return next ? 'Bucket paused' : 'Bucket resumed'
    })
  }

  const sync = () =>
    run('sync', async () => {
      const answer = await api.send('storage.vault.sync', { id: vault.id, remote_id: bucket.id })
      return answer.status === 'rerun_queued' ? 'A sync is running; another one follows' : 'Sync started'
    })

  const facts: [string, React.ReactNode][] = [
    ...(credential?.region && credential.region !== 'auto' ? [['Region', credential.region] as [string, React.ReactNode]] : []),
    ['Storage tier', tierLabel(provider, bucket.storage_tier)],
    ['Access', accessLabel(bucket.access)],
    ...(bucket.fill ? [['Files', <FilesFact key="f" fill={bucket.fill} />] as [string, React.ReactNode]] : []),
    ['Last sync', <LastSync key="l" bucket={bucket} />],
    ...(several ? [['Read from it', readOrderLabel(bucket.read_rank)] as [string, React.ReactNode]] : []),
    ...(credential ? [['Credential', credential.name] as [string, React.ReactNode]] : []),
  ]

  return (
    <li className="space-y-3.5 rounded-card border border-line bg-surface-1 p-4" data-testid="bucket-card">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <h3 className="text-sm font-medium text-fg">{provider}</h3>
            {several ?
              <Badge className="h-5 px-2 font-mono text-[11px]" title="Its short name, for commands">
                {bucket.name}
              </Badge>
            : null}
          </div>
          <p className="mt-0.5 font-mono text-xs break-all text-fg-subtle">{bucket.bucket}</p>
        </div>
        <span className="shrink-0" data-testid="bucket-state">
          <BucketStateBadge bucket={bucket} />
        </span>
      </div>

      <Filling vault={vault} bucket={bucket} />

      <dl className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3">
        {facts.map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-xs text-fg-subtle">{label}</dt>
            <dd className="mt-0.5 text-sm break-words text-fg">{value}</dd>
          </div>
        ))}
      </dl>

      <Access vault={vault} bucket={bucket} several={several} canManage={canManage} />
      {failure ?
        <Notice tone="danger" icon={TriangleExclamationIcon} title="The last sync didn’t finish" role="alert" testId="bucket-error">
          <span className="break-words">{failure}</span>
        </Notice>
      : null}
      {error ? <BucketRefusal error={error} vaultId={vault.id} /> : null}

      {bucket.state === 'removing' ? null : (
        <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3 empty:hidden">
          {several && !paused ?
            <Button size="sm" loading={busy === 'sync'} disabled={busy !== null} onClick={() => void sync()}>
              Sync now
            </Button>
          : null}
          {canManage ?
            <>
              <Button size="sm" variant={paused ? 'primary' : 'secondary'} loading={busy === 'pause'} disabled={busy !== null} onClick={() => void setPaused(!paused)}>
                {paused ? 'Resume' : 'Pause'}
              </Button>
              {several ?
                <>
                  <Button size="sm" disabled={busy !== null} onClick={onSettings}>
                    Settings
                  </Button>
                  <Button size="sm" variant="danger" className="sm:ml-auto" disabled={busy !== null || locked} onClick={onRemove} data-testid="bucket-remove">
                    Remove…
                  </Button>
                </>
              : null}
            </>
          : null}
        </div>
      )}
    </li>
  )
}

const FilesFact = ({ fill }: { fill: NonNullable<Bucket['fill']> }) => (
  <span className="tabular" data-testid="bucket-files">
    {lackingFiles(fill) ? `${formatInt(heldFiles(fill))} of ${formatInt(fill.files)}` : `All ${formatInt(fill.files)}`}
  </span>
)

export const LastSync = ({ bucket }: { bucket: Pick<Bucket, 'last_pass'> }) => {
  const last = lastSync(bucket)
  if (last.kind === 'never') return <>None yet</>
  const text =
    last.kind === 'running' ? 'Running now'
    : last.kind === 'failed' ? `Failed ${formatRelative(last.at)}`
    : last.kind === 'cancelled' ? `Stopped ${formatRelative(last.at)}`
    : formatRelative(last.at)
  return (
    <span className={last.kind === 'failed' ? 'text-danger' : undefined} title={formatDateTime(last.at)}>
      {text}
    </span>
  )
}

// How far the bucket is, and what the files it lacks wait for.
const Filling = ({ vault, bucket }: { vault: VaultDetail; bucket: Bucket }) => {
  const fill = bucket.fill
  if (!fill || bucket.state === 'removing') return null
  const filling = bucket.state === 'filling'
  const paused = bucket.state === 'paused'
  const lacks = lackingFiles(fill)
  if (!lacks && !filling) return null
  const ratio = fillRatio(fill)
  const syncOff = vault.sync?.enabled === false
  return (
    <div className="space-y-2" data-testid="bucket-filling">
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
          <span className={cn('inline-flex items-center gap-1.5', paused ? 'text-warn' : 'text-fg-muted')}>
            {paused ? <StatusIcon tone="warn" /> : null}
            {!lacks ? 'Every file is there. The next sync checks them.'
            : fill.pending_files ? `${filesText(fill.pending_files, fill.pending_bytes)} ${paused ? 'wait until you resume' : 'left to send'}`
            : 'Waiting for the files below'}
          </span>
          <span className="tabular text-fg-subtle" data-testid="bucket-percent">
            {fillPercent(ratio)}
          </span>
        </div>
        <Meter ratio={ratio} tone={paused ? 'warn' : 'accent'} label={`How much of the vault ${bucket.bucket} holds`} />
      </div>
      <ul className="space-y-1 text-xs text-fg-subtle empty:hidden">
        {fill.waiting_for_restore ?
          <li>
            {filesText(fill.waiting_for_restore, fill.waiting_bytes)} {fill.waiting_for_restore === 1 ? 'is' : 'are'} archived in the other
            buckets. Restore {fill.waiting_for_restore === 1 ? 'it' : 'them'} on the server with{' '}
            <code className="font-mono">vh fs restore</code>, then {fill.waiting_for_restore === 1 ? 'it is' : 'they are'} copied.
          </li>
        : null}
        {fill.source_unavailable ?
          <li>{filesLabel(fill.source_unavailable)} can’t be read from another bucket right now.</li>
        : null}
        {fill.missing ?
          <li>
            <StatusLine tone="danger">
              {filesLabel(fill.missing)} {fill.missing === 1 ? 'is' : 'are'} neither on this server nor in a bucket.
            </StatusLine>
          </li>
        : null}
        {syncOff && !paused ?
          <li>
            <StatusLine>
              The vault’s sync is off, so nothing is sent on its own.{' '}
              <Link href={`/vaults/${vault.id}/sync`} className="text-accent-text hover:underline">
                Turn it on
              </Link>
            </StatusLine>
          </li>
        : null}
      </ul>
    </div>
  )
}

const filesLabel = (n: number) => (n === 1 ? '1 file' : `${formatInt(n)} files`)

const Access = ({ vault, bucket, several, canManage }: { vault: VaultDetail; bucket: Bucket; several: boolean; canManage: boolean }) => {
  const text = accessText(bucket.access, several)
  if (!text || !bucket.access) return null
  const by = accessSetBy(bucket.access.set_by)
  return (
    <Notice
      tone="warn"
      icon={TriangleExclamationIcon}
      title={bucket.access.mode === 'none' ? 'Access is off' : 'Access is read-only'}
      role="status"
      testId="remote-access-notice">
      <p>{text}</p>
      <p className="mt-1 text-xs text-fg-subtle">
        {bucket.access.reason ? `Reason: ${bucket.access.reason}. ` : ''}
        {by ? `Set by ${by}` : 'Set'}
        {bucket.access.set_at ? `, ${formatDateTime(bucket.access.set_at)}` : ''}.{canManage ? ' To allow everything again, run on the server:' : ''}
      </p>
      {canManage ? <CommandCopy command={`vh vault remote access ${vault.id} --set full${several ? ` --remote ${bucket.name}` : ''}`} /> : null}
    </Notice>
  )
}

export default BucketCard
