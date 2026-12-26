'use client'

import React, { useEffect, useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { formatBytes, formatDateTime, formatRelative } from '@/lib/format'
import { isWsError } from '@/lib/ws/errors'
import { Button } from '@/components/ui/Button'
import { Field, Input, Select } from '@/components/ui/Field'
import { Panel } from '@/components/ui/Panel'
import { Spinner } from '@/components/ui/Spinner'
import { Meter } from '@/components/ui/Stat'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { JobProgress, Stays, useLocalJob } from '@/features/files/server/JobProgress'
import { quotaBytes, quotaDefaults, type QuotaUnit } from '@/features/vaults/fields'
import { withConfirmation } from '@/features/credentials/upstream/hooks'
import { VAULT_EDIT } from '@/features/vaults/hooks'
import type { VaultDetail } from '@/features/vaults/model'
import { cannotText, files, limitState, neverFrees, reasonText, running, type LocalStatus } from '@/models/localSpace'
import { STORE_NAME, type Store } from '@/models/storedWhere'

// How much of an S3 vault is on this server's disk. In a hybrid one, how new files are stored; in a cache one, the most it may
// take (local_limit_bytes).
const ServerSpacePanel = ({ vault }: { vault: VaultDetail }) => {
  const status = useWs('fs.local.status', { vault_id: vault.id }, { select: data => data.status, retry: false })
  // Without Lookup on the whole vault there is nothing to say.
  if (isWsError(status.error, 'denied', 'not_found')) return null
  const fixed = status.data && !status.data.hybrid && neverFrees(status.data)
  return (
    <Panel
      id="server-space"
      title="Space on this server"
      description={
        fixed ? undefined
        : status.data?.hybrid ? 'What is stored in the cloud is in the vault’s buckets only. Opening a file downloads it.'
        : 'Files that leave this server’s disk stay in the vault’s buckets. Opening one downloads it again.'
      }>
      {status.isPending ?
        <div className="flex justify-center py-6">
          <Spinner className="size-5" label="Loading" />
        </div>
      : status.error ? <InlineError error={status.error} />
      : fixed ? <p className="text-fg-muted text-sm">{cannotText(status.data.cannot!.reason)}</p>
      : <Body vault={vault} status={status.data} />}
    </Panel>
  )
}

const Body = ({ vault, status }: { vault: VaultDetail; status: LocalStatus }) => {
  const canEdit = useCan(VAULT_EDIT)
  const job = useLocalJob(vault.id).data
  const active = running(job)
  // The figures move while a job runs and once more when it ended.
  useEffect(() => {
    if (!active) return
    const timer = setInterval(() => void invalidate('fs.local.status'), 5000)
    return () => {
      clearInterval(timer)
      void invalidate('fs.local.status')
    }
  }, [active])

  const { files: all, on_disk: here, kept, hybrid } = status
  return (
    <div className="space-y-5">
      <div>
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 text-sm">
          <span className="text-fg tabular font-medium">
            {formatBytes(here.bytes)} of {formatBytes(all.bytes)} on this server
          </span>
          <span className="text-fg-subtle tabular text-xs">
            {here.files.toLocaleString('en-US')} of {files(all.files)}
          </span>
        </div>
        <Meter className="mt-2" ratio={all.bytes > 0 ? here.bytes / all.bytes : 0} label="Part of the vault that is on this server" />
        <p className="text-fg-subtle mt-2 text-xs">
          {hybrid ?
            'Choose “Store on disk” or “Store in cloud” on a file or folder at the top of the vault, in the file browser.'
          : <>
              {kept.files ? `${files(kept.files)}, ${formatBytes(kept.bytes)}, ${kept.files === 1 ? 'is' : 'are'} kept here by a setting. ` : ''}
              Choose “Keep on server” or “Free server space” on a file or folder in the file browser.
            </>}
        </p>
      </div>
      {status.cannot && !hybrid ? <p className="text-fg-muted text-sm">{cannotText(status.cannot.reason)}</p> : null}
      <Lost vaultId={vault.id} lost={status.lost} />
      {active ? <JobProgress vaultId={vault.id} job={job} canStop={canEdit} /> : null}
      {hybrid ? <Hybrid vault={vault} hybrid={hybrid} canEdit={canEdit} /> : <Limit vault={vault} status={status} canEdit={canEdit} />}
    </div>
  )
}

const Lost = ({ vaultId, lost }: { vaultId: number; lost: LocalStatus['lost'] }) => {
  const names = useWs('fs.keep.show', { vault_id: vaultId, path: '/' }, { enabled: Boolean(lost?.files), retry: false, select: data => data.view.lost_files }).data ?? []
  if (!lost?.files) return null
  return (
    <div role="alert" className="space-y-1">
      <p className="text-danger text-sm">
        {files(lost.files)}, {formatBytes(lost.bytes)}, {lost.files === 1 ? 'is' : 'are'} neither on this server nor in a bucket and can’t be opened.
      </p>
      {names.map(name => <p key={name} className="text-fg-subtle text-xs break-all">{name}</p>)}
      {names.length && lost.files > names.length ? <p className="text-fg-subtle text-xs">and {(lost.files - names.length).toLocaleString('en-US')} more</p> : null}
    </div>
  )
}

const Hybrid = ({ vault, hybrid, canEdit }: { vault: VaultDetail; hybrid: NonNullable<LocalStatus['hybrid']>; canEdit: boolean }) => {
  const ids = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const { leaving, last_run: run } = hybrid

  const save = async (where: Store) => {
    setBusy(true)
    setError(null)
    try {
      await withConfirmation(
        'archived_only',
        accepted => api.send('fs.store.set', { vault_id: vault.id, path: '/', where, apply: true, ...(accepted ? { archived_ok: true } : {}) }),
        () => ({
          title: 'Store new files in the cloud?',
          description: 'The bucket archives them: once a file has left this server, opening it takes a restore first, which lasts hours and is billed.',
          confirmLabel: STORE_NAME.cloud,
          tone: 'primary',
        }),
      )
      await invalidate('fs.local.status')
    } catch (e) {
      if (!isWsError(e, 'needs_confirmation')) setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {leaving.files ?
        <div className="space-y-2 text-sm" data-testid="leaving">
          <p className="text-fg-muted">
            {files(leaving.files)}, {formatBytes(leaving.bytes)}, stored in the cloud {leaving.files === 1 ? 'is still on this server and leaves by itself' : 'are still on this server and leave by themselves'}.
          </p>
          {run?.stays.length ?
            <Stays groups={run.stays.map(s => ({ key: s.reason, text: reasonText(s), files: s.files, bytes: s.bytes }))} />
          : null}
          {run ?
            <p className="text-fg-subtle text-xs" title={formatDateTime(run.at)}>
              Last checked {formatRelative(run.at)}
            </p>
          : null}
        </div>
      : null}
      {hybrid.unavailable ? <p className="text-warn text-sm">{hybrid.unavailable.charAt(0).toUpperCase() + hybrid.unavailable.slice(1)}</p> : null}
      <div className="border-line border-t pt-4">
        <Field
          label="New files and folders at the top of the vault"
          htmlFor={`${ids}-new`}
          hint="How they are stored until somebody chooses otherwise. What is there already stays as it is.">
          <div className="w-52">
            <Select id={`${ids}-new`} disabled={!canEdit || busy} value={hybrid.new_entries} onChange={e => void save(e.target.value as Store)}>
              {(['disk', 'cloud'] as const).map(s => <option key={s} value={s}>{STORE_NAME[s]}</option>)}
            </Select>
          </div>
        </Field>
        <InlineError error={error} className="mt-3" />
      </div>
    </>
  )
}

const Limit = ({ vault, status, canEdit }: { vault: VaultDetail; status: LocalStatus; canEdit: boolean }) => {
  const ids = useId()
  const initial = quotaDefaults(status.limit_bytes)
  const [amount, setAmount] = useState(initial.quota_amount)
  const [unit, setUnit] = useState<QuotaUnit>(initial.quota_unit)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const { quota_amount, quota_unit } = initial
  useEffect(() => {
    setAmount(quota_amount)
    setUnit(quota_unit)
  }, [quota_amount, quota_unit])

  const bytes = quotaBytes({ quota_amount: amount, quota_unit: unit })
  const changed = amount.trim() !== quota_amount || (Boolean(amount.trim()) && unit !== quota_unit)

  const save = async (limit: number | null) => {
    setBusy(true)
    setError(null)
    try {
      await api.send('storage.vault.update', { id: vault.id, local_limit_bytes: limit })
      await invalidate('fs.local.status', 'storage.vault.get', 'storage.vault.list')
      notify.success(limit === null ? 'Limit removed' : 'Limit saved')
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form
      noValidate
      className="border-line space-y-3 border-t pt-4"
      onSubmit={event => {
        event.preventDefault()
        if (!bytes) return setError(new Error('Enter a size above 0, or remove the limit.'))
        void save(bytes)
      }}>
      <Field
        label="Limit"
        htmlFor={`${ids}-limit`}
        hint="The most this vault may take on this server’s disk. Above it, the files that weren’t opened for the longest time leave the disk. Kept files never do.">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={`${ids}-limit`}
            inputMode="decimal"
            placeholder="No limit"
            disabled={!canEdit || busy}
            className="tabular w-32"
            value={amount}
            onChange={e => setAmount(e.target.value)}
          />
          <div className="w-24 shrink-0">
            <Select aria-label="Limit unit" disabled={!canEdit || busy} value={unit} onChange={e => setUnit(e.target.value as QuotaUnit)}>
              <option value="MiB">MiB</option>
              <option value="GiB">GiB</option>
              <option value="TiB">TiB</option>
            </Select>
          </div>
          {canEdit ?
            <Button type="submit" variant="primary" disabled={!changed} loading={busy}>
              {status.limit_bytes === null ? 'Set limit' : 'Change limit'}
            </Button>
          : null}
          {canEdit && status.limit_bytes !== null ?
            <Button variant="ghost" disabled={busy} onClick={() => void save(null)}>
              Remove limit
            </Button>
          : null}
        </div>
      </Field>
      <InlineError error={error} />
      <Check status={status} />
    </form>
  )
}

const Check = ({ status }: { status: LocalStatus }) => {
  const state = limitState(status)
  if (state === 'none') return null
  if (state === 'unchecked')
    return <p className="text-fg-subtle text-xs">Not checked yet. The server checks the limit after each sync of the vault.</p>
  const checked = status.checked!
  const over = formatBytes(checked.on_disk_bytes - status.limit_bytes!)
  return (
    <div className="space-y-2 text-sm">
      {state === 'unmet' ?
        <>
          <p className="text-warn">The limit can’t be met now: {over} more than that has to stay on this server.</p>
          <Stays groups={checked.stays.map(s => ({ key: s.reason, text: reasonText(s), files: s.files, bytes: s.bytes }))} />
        </>
      : state === 'waiting' ?
        <p className="text-fg-muted">{over} above the limit. The files leave this server once the buckets have them.</p>
      : <p className="text-fg-muted">Within the limit.</p>}
      <p className="text-fg-subtle text-xs" title={formatDateTime(checked.at)}>
        Last checked {formatRelative(checked.at)}
      </p>
    </div>
  )
}

export default ServerSpacePanel
