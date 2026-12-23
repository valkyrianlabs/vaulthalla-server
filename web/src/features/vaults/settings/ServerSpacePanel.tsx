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
import { VAULT_EDIT } from '@/features/vaults/hooks'
import type { VaultDetail } from '@/features/vaults/model'
import { cannotText, files, limitState, neverFrees, reasonText, running, type LocalStatus } from '@/models/localSpace'

// How much of an S3 vault is on this server's disk, and the most it may take (local_limit_bytes).
const ServerSpacePanel = ({ vault }: { vault: VaultDetail }) => {
  const status = useWs('fs.local.status', { vault_id: vault.id }, { select: data => data.status, retry: false })
  // Without Lookup on the whole vault there is nothing to say.
  if (isWsError(status.error, 'denied', 'not_found')) return null
  return (
    <Panel
      id="server-space"
      title="Space on this server"
      description={
        status.data && neverFrees(status.data) ? undefined : 'Files that leave this server’s disk stay in the vault’s buckets. Opening one downloads it again.'
      }>
      {status.isPending ?
        <div className="flex justify-center py-6">
          <Spinner className="size-5" label="Loading" />
        </div>
      : status.error ? <InlineError error={status.error} />
      : neverFrees(status.data) ? <p className="text-fg-muted text-sm">{cannotText(status.data.cannot!.reason)}</p>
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

  const { files: all, on_disk: here, kept } = status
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
          {kept.files ? `${files(kept.files)}, ${formatBytes(kept.bytes)}, ${kept.files === 1 ? 'is' : 'are'} kept here by a setting. ` : ''}
          Choose “Keep on server” or “Free server space” on a file or folder in the file browser.
        </p>
      </div>
      {status.cannot ? <p className="text-fg-muted text-sm">{cannotText(status.cannot.reason)}</p> : null}
      {active ? <JobProgress vaultId={vault.id} job={job} canStop={canEdit} /> : null}
      <Limit vault={vault} status={status} canEdit={canEdit} />
    </div>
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
