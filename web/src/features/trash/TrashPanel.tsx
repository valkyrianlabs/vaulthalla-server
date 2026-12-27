'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, queryClient, useWs, wsKey } from '@/lib/query'
import { isWsError } from '@/lib/ws/errors'
import { Button } from '@/components/ui/Button'
import { Field, Input, Select } from '@/components/ui/Field'
import { formatBytes } from '@/lib/format'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { Spinner } from '@/components/ui/Spinner'
import { notify } from '@/components/ui/Toast'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'
import { confirmed } from '@/features/trash/confirmed'
import { keepChoices, keepText, type TrashKeep } from '@/models/trash'

const SERVER = 'server'
const GIB = 1024 ** 3

// Vault settings → Trash (lazy): how long a deleted or replaced file stays. ops::trash::setKeep decides who may change it
// and asks before files get less time than now.
export default function TrashPanel({ vaultId }: { vaultId: number }) {
  const keep = useWs('trash.keep.get', { vault_id: vaultId }, { retry: false, select: d => d.keep })
  return (
    <Panel
      id="trash"
      title="Trash"
      description="Deleted and replaced files wait here before they are gone for good, on this server and in every bucket.">
      {keep.isPending ?
        <div className="flex justify-center py-6">
          <Spinner className="size-5" label="Loading" />
        </div>
      : keep.error ?
        <p className="text-fg-subtle text-sm">
          {isWsError(keep.error, 'denied') ?
            'Your role can’t view the trash settings of this vault.'
          : `The trash settings are unavailable from this server: ${keep.error.message}`}
        </p>
      : <Body vaultId={vaultId} keep={keep.data} />}
    </Panel>
  )
}

const Body = ({ vaultId, keep }: { vaultId: number; keep: TrashKeep }) => {
  const id = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const own = keep.setting_seconds ?? null
  const ownSize = keep.max_bytes ? String(Number((keep.max_bytes / GIB).toFixed(3))) : ''
  const [size, setSize] = useState(ownSize)
  const sizeChanged = size.trim() !== ownSize
  const sizeValid = !size.trim() || Number(size) >= 0.001

  const save = async (change: { seconds: number | null } | { max_bytes: number | null }) => {
    setBusy(true)
    setError(null)
    try {
      const saved = await confirmed(
        'trash_keep_less',
        { title: 'Keep less in the trash?', confirmLabel: 'Change' },
        async confirm => {
          const answer = await api.send('trash.keep.set', { vault_id: vaultId, ...change, confirm })
          queryClient.setQueryData(wsKey('trash.keep.get', { vault_id: vaultId }), answer)
        },
      )
      if (saved) notify.success('Trash setting saved')
      await invalidate('trash.list')
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  if (keep.managed_by)
    return <p className="text-fg-muted text-sm">{keep.managed_by}.</p>
  return (
    <div className="space-y-3">
      <Field
        label="Keep files for"
        htmlFor={id}
        hint={
          keep.bucket_seconds > keep.seconds ?
            `What somebody replaces or deletes in the bucket itself is kept here for ${keepText(keep.bucket_seconds)}, whatever you choose.`
          : 'When the disk is low or the trash is full, the oldest files go sooner.'
        }>
        <Select id={id} value={own === null ? SERVER : String(own)} disabled={busy} onChange={e => {
            const seconds = e.target.value === SERVER ? null : Number(e.target.value)
            if (seconds !== own) void save({ seconds })
          }}>
          <option value={SERVER}>The server’s setting ({keepText(keep.server_seconds)})</option>
          {keepChoices(keep).map(c => (
            <option key={c.seconds} value={c.seconds}>
              {c.label}
            </option>
          ))}
        </Select>
      </Field>
      <form
        className="flex items-end gap-2"
        onSubmit={e => {
          e.preventDefault()
          void save({ max_bytes: size.trim() ? Math.round(Number(size) * GIB) : null })
        }}>
        <Field
          className="flex-1"
          label="At most, in GB"
          htmlFor={`${id}-size`}
          hint={
            keep.limit_bytes ?
              `The trash of this vault can take ${formatBytes(keep.limit_bytes)} of this server now. The oldest files go first, and a larger file isn’t kept.`
            : 'Empty: only the server’s limit for all vaults together.'
          }>
          <Input
            id={`${id}-size`}
            inputMode="decimal"
            placeholder="The server’s limit"
            value={size}
            disabled={busy}
            onChange={e => setSize(e.target.value)}
          />
        </Field>
        {sizeChanged ?
          <Button type="submit" size="sm" variant="secondary" loading={busy} disabled={!sizeValid}>
            Save
          </Button>
        : null}
      </form>
      {keep.warning ?
        <Notice tone="warn" icon={TriangleExclamationIcon} role="note">
          {keep.warning}
        </Notice>
      : null}
      <InlineError error={error} />
    </div>
  )
}
