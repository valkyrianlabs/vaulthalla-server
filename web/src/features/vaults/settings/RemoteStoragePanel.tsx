'use client'

import React, { useEffect, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import { useSearchParams } from 'next/navigation'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { isWsError } from '@/lib/ws/errors'
import { DASH, formatBytes, formatDateTime, formatDuration, formatInt } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { confirm } from '@/components/ui/Confirm'
import { Label } from '@/components/ui/Field'
import { DefinitionList, Panel } from '@/components/ui/Panel'
import { Meter } from '@/components/ui/Stat'
import { Notice } from '@/components/ui/Notice'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { cn } from '@/util/cn'
import { Loading } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { useCredentials } from '@/features/vaults/hooks'
import type { VaultDetail } from '@/features/vaults/model'
import BucketCard from '@/features/vaults/buckets/BucketCard'
import { BucketPicker, EMPTY_CHOICE, type BucketChoice } from '@/features/vaults/buckets/BucketPicker'
import { bucketProvider, refreshBuckets, useBuckets, useCanManageBuckets } from '@/features/vaults/buckets/hooks'
import { BucketRefusal } from '@/features/vaults/buckets/parts'
import { MAX_BUCKETS } from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'
import {
  activeOperation,
  canAbort,
  isRunning,
  lastError,
  phaseLabel,
  progressRatio,
  type VaultRemoteStatus,
} from '@/models/vaultRemote'

const AddBucketDialog = dynamic(() => import('@/features/vaults/buckets/AddBucketDialog'), { ssr: false })
const RemoveBucketDialog = dynamic(() => import('@/features/vaults/buckets/RemoveBucketDialog'), { ssr: false })
const BucketSettingsDialog = dynamic(() => import('@/features/vaults/buckets/BucketSettingsDialog'), { ssr: false })

// The buckets of one vault. A local vault gets its first one here (attach); a vault with buckets shows each of them
// (vault.remote.list), adds, changes and removes them (design/storage/several-buckets.md), and gives up the last one
// (detach, design/storage/attach-remote.md). Attaching, detaching and removing run in the daemon's background service:
// this panel starts them (with the keys step-up the client handles), polls vault.remote.status every 3 s while one
// runs, and renders what it says. Unknown values stay "—".
const RemoteStoragePanel = ({ vault }: { vault: VaultDetail }) => {
  const s3 = vault.type === 's3'
  const canManage = useCanManageBuckets()
  const credentials = useCredentials()
  const status = useWs(
    'vault.remote.status',
    { vault_id: vault.id },
    {
      select: data => ((data.vaults ?? [])[0] ?? null) as VaultRemoteStatus | null,
      refetchInterval: query => (isRunning(((query.state.data?.vaults ?? [])[0] ?? null) as VaultRemoteStatus | null) ? 3_000 : false),
      retry: false,
    },
  )
  const list = useBuckets(vault.id, s3)
  const buckets = list.data ?? vault.remotes ?? []
  const several = buckets.length > 1
  const operation = activeOperation(status.data)

  // Coming back from "add a credential" (?add_bucket=1&api_key_id=…&bucket=…): the form opens with it.
  const params = useSearchParams()
  const linked = params?.get('add_bucket') === '1' ? { apiKeyId: params.get('api_key_id') ?? '', bucket: params.get('bucket') ?? '' } : null
  const [open, setOpen] = useState<null | { kind: 'add' } | { kind: 'remove' | 'settings'; bucket: Bucket }>(
    linked && s3 && canManage ? { kind: 'add' } : null,
  )

  // When an operation ends (the vault switched, or it stopped) or a bucket's state changed, the vault itself changed:
  // refresh it everywhere.
  const running = isRunning(status.data)
  const states = list.data?.map(b => `${b.id}:${b.state}`).join()
  const seen = useRef({ running, states })
  useEffect(() => {
    const before = seen.current
    seen.current = { running, states: states ?? before.states }
    if ((before.running && !running) || (before.states !== undefined && states !== undefined && before.states !== states))
      void invalidate('storage.vault.get', 'storage.vault.list', 'stats.system.storage', ...(before.running && !running ? (['vault.remote.list'] as const) : []))
  }, [running, states])

  if (status.error && isWsError(status.error, 'denied')) return null
  return (
    <Panel
      id="remote-storage"
      title={several ? 'Buckets' : 'Bucket'}
      description={
        !s3 ? 'Keep this vault in a bucket at a storage provider: encrypted, and without taking it offline.'
        : several ? 'Each bucket gets a full copy of this vault, encrypted. If one is lost, the vault goes on with the others.'
        : 'Where this vault keeps its files.'
      }
      actions={status.data ? <OperationBadge status={status.data} /> : null}>
      {status.isPending || (s3 && list.isPending && !buckets.length) ?
        <Loading rows={3} />
      : status.error && !buckets.length ?
        <p className="text-sm text-fg-subtle">The server can’t say where this vault is kept right now.</p>
      : <div className="space-y-4">
          {operation && status.data ?
            <Progress vault={vault} status={status.data} op={operation} />
          : <LastOutcome status={status.data ?? null} />}
          {s3 ?
            <>
              <ul className="space-y-3">
                {buckets.map(bucket => (
                  <BucketCard
                    key={bucket.id}
                    vault={vault}
                    bucket={bucket}
                    several={several}
                    locked={operation !== null}
                    credentials={credentials.data}
                    canManage={canManage}
                    onSettings={() => setOpen({ kind: 'settings', bucket })}
                    onRemove={() => setOpen({ kind: 'remove', bucket })}
                  />
                ))}
              </ul>
              {canManage && !operation ?
                <>
                  <AddSection count={buckets.length} onAdd={() => setOpen({ kind: 'add' })} />
                  {several ? null : <DetachSection vault={vault} />}
                </>
              : null}
            </>
          : operation ? null
          : <AttachForm vault={vault} canManage={canManage} initial={linked} />}
        </div>
      }
      {open?.kind === 'add' ?
        <AddBucketDialog vault={vault} buckets={buckets} initial={linked ?? undefined} onClose={() => setOpen(null)} />
      : null}
      {open?.kind === 'remove' ?
        <RemoveBucketDialog vault={vault} bucket={open.bucket} onClose={() => setOpen(null)} />
      : null}
      {open?.kind === 'settings' ?
        <BucketSettingsDialog
          vault={vault}
          bucket={open.bucket}
          provider={bucketProvider(open.bucket, credentials.data)}
          onClose={() => setOpen(null)}
        />
      : null}
    </Panel>
  )
}

const AddSection = ({ count, onAdd }: { count: number; onAdd: () => void }) => (
  <div className="flex flex-wrap items-center justify-between gap-3">
    <p className="min-w-0 flex-1 basis-60 text-sm text-fg-subtle">
      {count >= MAX_BUCKETS ?
        `A vault can be in ${MAX_BUCKETS} buckets at most.`
      : count > 1 ?
        'Keep another full copy of this vault in a further bucket.'
      : 'Keep a second full copy of this vault, for example at another provider.'}
    </p>
    {count >= MAX_BUCKETS ? null : (
      <Button onClick={onAdd} data-testid="bucket-add">
        Add a bucket…
      </Button>
    )}
  </div>
)

const OperationBadge = ({ status }: { status: VaultRemoteStatus }) => {
  const op = activeOperation(status)
  if (!op) return null
  const state = op === 'detach' ? status.detach?.state : status.attach?.state
  const failed = state === 'failed'
  return (
    <Badge tone={failed ? 'danger' : 'info'} dot pulse={!failed}>
      {op === 'attach' ? 'Attaching' : status.detach?.removal ? 'Removing a bucket' : 'Detaching'}
      {failed ? ' · stopped' : ''}
    </Badge>
  )
}

// What the last finished operation did, in one line.
const LastOutcome = ({ status }: { status: VaultRemoteStatus | null }) => {
  const detach = status?.detach
  const attach = status?.attach
  if (detach?.state === 'done')
    return (
      <p className="text-sm text-fg-subtle">
        {detach.removal ? 'Removed' : 'Detached'} {formatDateTime(detach.done_at)}. The bucket{' '}
        <span className="font-mono text-xs">{detach.bucket}</span> was left as it was.
        {detach.lost?.files.length ? ` ${formatInt(detach.lost.files.length)} file(s) that only the bucket had are lost.` : ''}
      </p>
    )
  if (detach?.state === 'aborted')
    return (
      <p className="text-sm text-fg-subtle">
        {detach.removal ? 'Removing' : 'Detaching'} <span className="font-mono text-xs">{detach.bucket}</span> was aborted{' '}
        {formatDateTime(detach.aborted_at)}. The vault kept the bucket.
      </p>
    )
  if (attach?.state === 'done') return <p className="text-sm text-fg-subtle">Attached {formatDateTime(attach.done_at)}.</p>
  if (attach?.state === 'aborted')
    return (
      <p className="text-sm text-fg-subtle">
        An attach was aborted {formatDateTime(attach.aborted_at)}; what it uploaded was deleted from the bucket.
      </p>
    )
  return null
}

const Progress = ({ vault, status, op }: { vault: VaultDetail; status: VaultRemoteStatus; op: 'attach' | 'detach' }) => {
  const canManage = useCanManageBuckets()
  const [busy, setBusy] = useState<null | 'abort' | 'resume'>(null)
  const [error, setError] = useState<unknown>(null)
  const p = status.progress
  const ratio = progressRatio(p)
  const state = op === 'detach' ? status.detach!.state : status.attach!.state
  const failed = state === 'failed'
  const abortAsked = (op === 'detach' ? status.detach?.abort_requested_at : status.attach?.abort_requested_at) !== null
  const bucket = op === 'detach' ? status.detach?.bucket : status.attach?.bucket
  const error_ = lastError(status)
  const removal = op === 'detach' ? status.detach?.removal : null // one of several buckets is taken away

  const run = async (kind: NonNullable<typeof busy>, fn: () => Promise<unknown>, done: string) => {
    setBusy(kind)
    setError(null)
    try {
      await fn()
      await refreshBuckets()
      notify.success(done, vault.name)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(null)
    }
  }

  const abort = async () => {
    const ok = await confirm({
      title:
        removal ? 'Keep the bucket?'
        : op === 'detach' ? 'Abort the detach?'
        : 'Abort the attach?',
      description:
        removal ? 'The vault keeps the bucket and syncs with it again. Files fetched so far stay on this server.'
        : op === 'detach' ?
          'The vault stays an S3 vault and keeps syncing with its bucket. Files fetched so far stay on this server.'
        : 'Everything the attach uploaded is deleted from the bucket; nothing else in it is touched. The vault stays local.',
      confirmLabel: removal ? 'Keep the bucket' : 'Abort',
      tone: removal ? 'primary' : 'danger',
      typeToConfirm: vault.name,
    })
    if (ok)
      void run(
        'abort',
        () => api.send('vault.remote.abort', { vault_id: vault.id, confirm: vault.name }),
        removal ? 'The vault keeps the bucket' : 'Abort requested',
      )
  }

  const resume = () =>
    run(
      'resume',
      () =>
        removal ?
          api.send('vault.remote.remove', {
            vault_id: vault.id,
            remote_id: removal.remote_id,
            confirm: vault.name,
            fetch_first: removal.fetch_first,
            archived_ok: removal.archived_ok,
          })
        : op === 'detach' ?
          api.send('vault.remote.detach', { vault_id: vault.id, confirm: vault.name })
        : api.send('vault.remote.attach', {
            vault_id: vault.id,
            api_key_id: status.attach!.api_key_id ?? 0,
            bucket: status.attach!.bucket,
            storage_tier: status.attach!.storage_tier,
            accept_unpriced: status.attach!.accept_unpriced,
          }),
      removal ? 'Removal resumed'
      : op === 'detach' ? 'Detach resumed'
      : 'Attach resumed',
    )

  const files = p ? `${formatInt(p.files_done)} of ${formatInt(p.files_total)}` : DASH
  const bytes = p ? `${formatBytes(p.bytes_done)} of ${formatBytes(p.bytes_total)}` : DASH
  const estimate = op === 'detach' ? status.detach?.estimate : null
  return (
    <div className="space-y-4" data-testid="remote-progress">
      <div className="space-y-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
          <span className={cn('inline-flex items-center gap-1.5', failed ? 'text-danger' : 'text-fg')}>
            {failed ? <StatusIcon tone="danger" /> : null}
            {failed ?
              removal ? 'Removing the bucket stopped' : 'Stopped before the switch'
            : phaseLabel(p?.phase ?? state)}</span>
          <span className="tabular text-fg-subtle">{ratio === null ? DASH : `${Math.round(ratio * 100)} %`}</span>
        </div>
        <Meter ratio={ratio} tone={failed ? 'danger' : 'accent'} label={removal ? 'Removal progress' : op === 'detach' ? 'Detach progress' : 'Attach progress'} />
      </div>
      <DefinitionList
        items={[
          ['Bucket', <span key="b" className="font-mono text-xs">{bucket || DASH}</span>],
          [op === 'detach' ? 'Files held here' : 'Files uploaded', <span key="f" className="tabular">{files}</span>],
          ['Bytes', <span key="by" className="tabular">{bytes}</span>],
          [
            'Rate',
            <span key="r" className="tabular">
              {p?.bytes_per_second ? `${formatBytes(p.bytes_per_second)}/s` : DASH}
              {p?.eta_seconds ? ` · about ${formatDuration(p.eta_seconds)} left` : ''}
            </span>,
          ],
          ...(op === 'detach' && status.detach ?
            [
              [
                'Fetched from the bucket',
                <span key="h" className="tabular">
                  {formatInt(status.detach.items.files_fetched)} file(s)
                  {/* The other buckets keep the vault's recovery envelopes: a removal copies none. */}
                  {removal ? '' : `; ${formatInt(status.detach.items.envelopes_copied)} recovery envelope(s) copied to this server`}
                </span>,
              ] as [React.ReactNode, React.ReactNode],
            ]
          : []),
          ...(estimate && (estimate.history_in_bucket_only || estimate.trash_without_local_copy) ?
            [
              [
                'Stays only in the bucket',
                <span key="s" className="tabular">
                  {formatInt(estimate.history_in_bucket_only)} earlier version(s),{' '}
                  {formatInt(estimate.trash_without_local_copy)} trashed file(s) without a local copy
                </span>,
              ] as [React.ReactNode, React.ReactNode],
            ]
          : []),
        ]}
      />
      {error_ ?
        <Notice tone="danger" role="alert">
          {error_}
        </Notice>
      : null}
      <p className="text-xs text-fg-subtle">
        {failed ?
          removal ? 'The vault still uses the bucket and syncs with it as before. Resume to go on removing it, or keep it.'
          : op === 'detach' ?
            'The vault is still an S3 vault and syncs as before. Resume to pick up where it stopped, or abort it.'
          : 'The vault is still local and untouched. Resume with the same bucket, or abort to delete what was uploaded.'
        : abortAsked ?
          'Abort requested: the server is ending it.'
        : removal ?
          'The vault stays in use and sends nothing more to this bucket. First this server checks its copy of every file no other bucket has. The bucket itself is left as it is.'
        : op === 'detach' ?
          'The vault stays in use and keeps syncing until every file is held and verified here; then it switches in one step.'
        : 'The vault stays local and in use until every upload is verified; then it switches in one step.'}
      </p>
      {error ? <BucketRefusal error={error} vaultId={vault.id} /> : null}
      {canManage ?
        <div className="flex flex-wrap justify-end gap-2">
          {canAbort(status) ?
            <Button variant={removal ? 'secondary' : 'danger'} loading={busy === 'abort'} disabled={busy !== null} onClick={() => void abort()}>
              {removal ? 'Keep the bucket…' : 'Abort…'}
            </Button>
          : null}
          {failed && !abortAsked ?
            <Button variant="primary" loading={busy === 'resume'} disabled={busy !== null} onClick={() => void resume()}>
              Resume
            </Button>
          : null}
        </div>
      : null}
    </div>
  )
}

const AttachForm = ({
  vault,
  canManage,
  initial,
}: {
  vault: VaultDetail
  canManage: boolean
  initial: Partial<BucketChoice> | null
}) => {
  const [choice, setChoice] = useState<BucketChoice>({ ...EMPTY_CHOICE, ...initial })
  const [acceptUnpriced, setAcceptUnpriced] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const bucket = choice.bucket.trim()

  if (!canManage) return <p className="text-sm text-fg-subtle">This vault keeps its data on this server only.</p>

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setError(null)
    if (!choice.apiKeyId || !bucket) {
      setError(new Error('Choose a credential and a bucket.'))
      return
    }
    const ok = await confirm({
      title: `Attach “${bucket}” to ${vault.name}?`,
      description:
        'Every file is uploaded to the bucket encrypted and under a name that says nothing, checked, and then the vault switches to the bucket in one step. The bucket must be empty. Until then the vault stays local and in use; you can abort at any time before the switch.',
      confirmLabel: 'Attach',
      tone: 'primary',
    })
    if (!ok) return
    setBusy(true)
    try {
      await api.send('vault.remote.attach', {
        vault_id: vault.id,
        api_key_id: Number(choice.apiKeyId),
        bucket,
        storage_tier: choice.tier || null,
        accept_unpriced: acceptUnpriced,
      })
      await refreshBuckets()
      notify.success('Attach started', vault.name)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-4" data-testid="remote-attach-form">
      <p className="text-sm text-fg-subtle">
        First you need a way back that doesn’t depend on this server: a recovery recipient, or an export of the vault’s key.
        Files in an old storage format have to be converted before. You see what it will cost before anything starts.
      </p>
      <fieldset disabled={busy} className="space-y-4">
        <BucketPicker vaultId={vault.id} value={choice} onChange={setChoice} />
        <div className="flex items-center gap-2">
          <Checkbox id="attach-unpriced" checked={acceptUnpriced} onCheckedChange={setAcceptUnpriced} />
          <Label htmlFor="attach-unpriced">Start even if the cost can’t be priced</Label>
        </div>
      </fieldset>
      {error ? <BucketRefusal error={error} vaultId={vault.id} /> : null}
      <div className="flex justify-end">
        <Button type="submit" variant="primary" loading={busy}>
          Attach bucket…
        </Button>
      </div>
    </form>
  )
}

const DetachSection = ({ vault }: { vault: VaultDetail }) => {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const { data: known } = useWs('sync.bucket.get', { vault_id: vault.id }, { retry: false })
  const lost = known?.lost?.files ?? 0

  const detach = async () => {
    const ok = await confirm({
      title: `Detach the bucket from ${vault.name}?`,
      description:
        known?.stopped_at ?
          `Nothing is fetched, as this isn’t the bucket the vault knew.${lost ? ` ${formatInt(lost)} file(s) that only the bucket had are lost, and leave the vault.` : ''} Every file on this server is verified; then the vault becomes a local vault in one step. The bucket is left as it is.`
        : 'Every file without a copy on this server is fetched from the bucket and every copy is verified; then the vault becomes a local vault in one step. The bucket and every object in it are left as they are. Earlier versions only the bucket holds stay in the bucket.',
      confirmLabel: 'Detach',
      tone: 'danger',
      typeToConfirm: vault.name,
    })
    if (!ok) return
    setBusy(true)
    setError(null)
    try {
      await api.send('vault.remote.detach', { vault_id: vault.id, confirm: vault.name })
      await refreshBuckets()
      notify.success('Detach started', vault.name)
    } catch (e) {
      setError(e)
      // It got another bucket meanwhile: show them.
      if (isWsError(e) && e.code === 'several_remotes_unsupported') void refreshBuckets()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-3">
      {error ? <BucketRefusal error={error} vaultId={vault.id} /> : null}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="min-w-0 flex-1 basis-60 text-sm text-fg-subtle">
          Keep every file on this server and stop using <span className="font-mono text-xs">{vault.bucket || 'the bucket'}</span>.
        </p>
        <Button loading={busy} onClick={() => void detach()} data-testid="remote-detach">
          Detach bucket…
        </Button>
      </div>
    </div>
  )
}

export default RemoteStoragePanel
