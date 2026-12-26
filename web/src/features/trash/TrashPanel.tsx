'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, queryClient, useWs, wsKey } from '@/lib/query'
import { isWsError } from '@/lib/ws/errors'
import { Field, Select } from '@/components/ui/Field'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { Spinner } from '@/components/ui/Spinner'
import { notify } from '@/components/ui/Toast'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'
import { confirmed } from '@/features/trash/confirmed'
import { keepChoices, keepText, type TrashKeep } from '@/models/trash'

const SERVER = 'server'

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

  const save = async (value: string) => {
    const seconds = value === SERVER ? null : Number(value)
    if (seconds === own) return
    setBusy(true)
    setError(null)
    try {
      const saved = await confirmed(
        'trash_keep_less',
        { title: 'Keep files in the trash for less time?', confirmLabel: 'Change' },
        async confirm => {
          const answer = await api.send('trash.keep.set', { vault_id: vaultId, seconds, confirm })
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
    return (
      <p className="text-fg-muted text-sm">
        The server “{keep.managed_by}” is in charge of this vault, and decides how long its trash keeps files.
      </p>
    )
  return (
    <div className="space-y-3">
      <Field
        label="Keep files for"
        htmlFor={id}
        hint={
          keep.least_seconds > 0 ?
            `At least ${keepText(keep.least_seconds)} in this vault, because syncing with its bucket can replace files too.`
          : 'On a nearly full disk the oldest files go sooner, though none within its first hour.'
        }>
        <Select id={id} value={own === null ? SERVER : String(own)} disabled={busy} onChange={e => void save(e.target.value)}>
          <option value={SERVER}>The server’s setting ({keepText(keep.server_seconds)})</option>
          {keepChoices(keep).map(c => (
            <option key={c.seconds} value={c.seconds}>
              {c.label}
            </option>
          ))}
        </Select>
      </Field>
      {keep.warning ?
        <Notice tone="warn" icon={TriangleExclamationIcon} role="note">
          {keep.warning}
        </Notice>
      : null}
      <InlineError error={error} />
    </div>
  )
}
