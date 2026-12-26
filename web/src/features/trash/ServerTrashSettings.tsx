'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, queryClient, useWs, wsKey } from '@/lib/query'
import { formatBytes } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Field, Input, Select } from '@/components/ui/Field'
import { InlineError, QueryState } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { confirmed } from '@/features/trash/confirmed'
import { KEEP_CHOICES, keepText, keepValue, type TrashServer } from '@/models/trash'

// Settings → Trash: the server's time and size limits (config.yaml trash.*). It counts at once and for what is in the trash
// already, so the server says first how much goes.
export default function ServerTrashSettings() {
  const query = useWs('trash.server.get', {}, { retry: false, select: d => d.server })
  return <QueryState query={query}>{s => <Form key={`${s.keep}|${s.max_size}|${s.low_space}`} server={s} />}</QueryState>
}

const Form = ({ server }: { server: TrashServer }) => {
  const id = useId()
  const [keep, setKeep] = useState(server.keep_seconds)
  const [maxSize, setMaxSize] = useState(server.max_size)
  const [lowSpace, setLowSpace] = useState(server.low_space)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const choices = KEEP_CHOICES.some(c => c.seconds === server.keep_seconds) ? KEEP_CHOICES
    : [...KEEP_CHOICES, { seconds: server.keep_seconds, label: keepText(server.keep_seconds) }].sort((a, b) => a.seconds - b.seconds)
  const dirty = keep !== server.keep_seconds || maxSize !== server.max_size || lowSpace !== server.low_space

  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      const saved = await confirmed('trash_keep_less', { title: 'Keep less in the trash?', confirmLabel: 'Change' }, async confirm => {
        const answer = await api.send('trash.server.set', {
          keep: keep === server.keep_seconds ? null : keepValue(keep),
          max_size: maxSize === server.max_size ? null : maxSize.trim(),
          low_space: lowSpace === server.low_space ? null : lowSpace.trim(),
          confirm,
        })
        queryClient.setQueryData(wsKey('trash.server.get', {}), answer)
      })
      if (saved) notify.success('Trash settings saved')
      await invalidate('trash.keep.get', 'trash.list')
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4" data-testid="server-trash-settings">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Keep files for" htmlFor={`${id}-keep`} hint="In every vault without a time of its own, on this server and in its buckets. A vault whose sync can replace files keeps them for at least an hour.">
          <Select id={`${id}-keep`} value={String(keep)} disabled={busy} onChange={e => setKeep(Number(e.target.value))}>
            {choices.map(c => (
              <option key={c.seconds} value={c.seconds}>
                {c.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          label="Size limit"
          htmlFor={`${id}-size`}
          hint={`A share of the disk (5%), a size (200GB) or off. All vaults together${server.limit_bytes ? `: ${formatBytes(server.limit_bytes)} now` : ''}. The oldest files go first, and a larger file isn’t kept.`}>
          <Input id={`${id}-size`} value={maxSize} disabled={busy} onChange={e => setMaxSize(e.target.value)} />
        </Field>
        <Field
          label="Empty it early when less is free than"
          htmlFor={`${id}-low`}
          hint={`A share of the disk (10%) or a size (50GB).${server.disk ? ` ${formatBytes(server.disk.free_bytes)} of ${formatBytes(server.disk.size_bytes)} are free now.` : ''}`}>
          <Input id={`${id}-low`} value={lowSpace} disabled={busy} onChange={e => setLowSpace(e.target.value)} />
        </Field>
      </div>
      {dirty ?
        <Button variant="primary" size="sm" loading={busy} onClick={() => void save()}>
          Save the trash settings
        </Button>
      : null}
      <InlineError error={error} />
    </div>
  )
}
