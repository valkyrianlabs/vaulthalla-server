'use client'

import React, { useId, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { invalidate, queryClient } from '@/lib/query'
import { formatBytes, formatDateTime } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { Stays } from '@/features/files/server/JobProgress'
import { Line, refusal, stayRows, Waiting, type BodyProps } from '@/features/files/server/parts'
import { SETTING_NAME } from '@/models/localSetting'
import { files, isSet, mergeStays, sum, type BucketOnlyReport, type KeepView } from '@/models/localSpace'

// The two settings that only change what the server does from now on: no job, nothing is downloaded.

const useApply = <T,>(vaultId: number, items: T[], one: (item: T) => Promise<unknown>, done: () => void) => {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const apply = async () => {
    setBusy(true)
    setError(null)
    try {
      for (const item of items) await one(item)
      done()
    } catch (e) {
      setError(new Error(refusal(e)))
    } finally {
      setBusy(false)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['fs', `vault:${vaultId}`] }),
        invalidate('fs.metadata', 'fs.keep.show', 'fs.local.status'),
      ])
    }
  }
  return { busy, error, apply }
}

// ---------- only in the bucket ----------

export const BucketOnly = ({ vault, entries, onClose, title }: BodyProps) => {
  const ids = useId()
  const [typed, setTyped] = useState('')
  const paths = entries.map(e => e.path)
  const plan = useQuery({
    queryKey: ['server-space', 'bucket', vault.id, paths],
    queryFn: async () => {
      const out: BucketOnlyReport[] = []
      for (const path of paths) out.push((await api.send('fs.bucket_only.set', { vault_id: vault.id, path })).report)
      return out
    },
    staleTime: 0,
    gcTime: 0,
  })
  const reports = plan.data ?? []
  const left = reports.filter(r => !isSet(r))
  const archived = left.some(r => r.archived)
  const conditions = [...new Set(left.flatMap(r => r.archived_conditions))]
  const all = sum(reports.map(r => r.files))
  const here = sum(reports.map(r => r.on_disk))
  const goes = sum(reports.map(r => r.goes))
  const stays = mergeStays(reports)
  const folder = entries.some(e => e.kind === 'dir')
  const agreed = reports.length === 1 ? reports[0].view.archived_ok : null

  const { busy, error, apply } = useApply(
    vault.id,
    left,
    r =>
      api.send('fs.bucket_only.set', {
        vault_id: vault.id,
        path: r.view.path,
        apply: true,
        ...(r.archived ? { archived_ok: true, confirm: typed } : {}),
      }),
    () => {
      notify.success(`Set to “${SETTING_NAME.bucket}”`, here.files ? 'The files leave this server by themselves, once the buckets are proven to have them.' : undefined)
      onClose()
    },
  )

  return (
    <DialogContent
      title={title}
      description={`${folder ? 'What is in the folder now, and what is added later, is' : 'The file is'} uploaded like everything else in this vault. Once the vault’s buckets are proven to have a file, it leaves this server’s disk by itself.`}
      footer={
        plan.data && !left.length ?
          <Button variant="primary" onClick={onClose}>Close</Button>
        : <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button
              variant="primary"
              loading={busy}
              disabled={!plan.data || (archived && typed !== vault.name)}
              onClick={() => void apply()}>
              {SETTING_NAME.bucket}
            </Button>
          </>
      }>
      {plan.error ? <InlineError error={new Error(refusal(plan.error))} />
      : !plan.data ? <Waiting text="Looking at the files…" />
      : <div className="space-y-4" data-testid="bucket-only-plan">
          {left.length ? null : (
            <Line>
              This is set already.
              {agreed ? ` ${agreed.by ?? 'Somebody'} agreed on ${formatDateTime(agreed.at)} that archived copies are enough.` : ''}
            </Line>
          )}
          <Line>
            {all.files === 0 ? 'There are no files here yet.'
            : here.files === 0 ? 'None of it is on this server’s disk now.'
            : <>
                {files(here.files)}, <span className="text-fg tabular">{formatBytes(here.bytes)}</span>, {here.files === 1 ? 'is' : 'are'} on this server now
                {goes.files === here.files ? '.' : goes.files ? `, and ${goes.files.toLocaleString('en-US')} of them can go with the next check.` : ', and can’t go yet.'}
              </>}
          </Line>
          {stays.length ?
            <div className="space-y-2">
              <p className="text-fg text-sm font-medium">Stays here for now</p>
              <Stays groups={stayRows(stays)} />
            </div>
          : null}
          <Line>To open such a file later, this server downloads it again. It then stays here for {reports.some(r => r.archived) ? 'a week' : 'a day'} before it goes.</Line>
          {archived ?
            <div className="rounded-card border-warn/40 bg-warn-soft space-y-3 border p-3.5" data-testid="archived-consent">
              <p className="text-fg text-sm font-medium">The only copies will be archived ones</p>
              <Line>Opening a file then needs a restore first. That takes hours, and the provider bills it.</Line>
              {conditions.map(c => <p key={c} className="text-fg-subtle text-xs">{c}</p>)}
              <Field label={`Type the vault’s name, ${vault.name}, to agree`} htmlFor={`${ids}-name`}>
                <Input id={`${ids}-name`} value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
              </Field>
            </div>
          : null}
          <InlineError error={error} />
        </div>}
    </DialogContent>
  )
}

// ---------- the vault's setting ----------

const FROM_NOW: Readonly<Record<NonNullable<KeepView['vault_keeps']>, string>> = {
  what_it_needs: 'This vault keeps on this server what was used last. The files may leave its disk when you free space, or when the vault’s limit needs it.',
  unless_set: 'This vault keeps its files on this server. From now on, no more files leave its disk here.',
  everything: 'This vault keeps its files on this server.',
}

export const VaultSetting = ({ vault, entries, onClose, title }: BodyProps) => {
  const paths = entries.map(e => e.path)
  const views = useQuery({
    queryKey: ['server-space', 'show', vault.id, paths],
    queryFn: () => Promise.all(paths.map(async path => (await api.send('fs.keep.show', { vault_id: vault.id, path })).view)),
    staleTime: 0,
    gcTime: 0,
  })
  const list = views.data ?? []
  const above = [...new Map(list.flatMap(v => (v.above && v.above !== 'vault' && v.above_from ? [[v.above_from, v.above] as const] : [])))]
  const below = list.some(v => v.below.length)
  const keeps = list[0]?.vault_keeps ?? 'what_it_needs'
  const away = sum(list.map(v => ({ files: v.files.files - v.on_disk.files, bytes: v.files.bytes - v.on_disk.bytes })))

  const { busy, error, apply } = useApply(
    vault.id,
    list,
    async view => {
      const at = { vault_id: vault.id, path: view.path }
      // A folder above has a setting: only one of its own lets this one follow the vault. It replaces what the item has in
      // one step, since without any the folder's would hold, and files could leave this server.
      const now = view.own && (view.above ?? 'vault') === 'vault' ? (await api.send('fs.keep.clear', at)).view : view
      if (now.setting !== 'vault') await api.send('fs.keep.set', { ...at, keep: false, apply: true })
    },
    onClose,
  )

  return (
    <DialogContent
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!views.data} onClick={() => void apply()}>Use the vault’s setting</Button>
        </>
      }>
      {views.error ? <InlineError error={new Error(refusal(views.error))} />
      : !views.data ? <Waiting text="Looking at the setting…" />
      : <div className="space-y-3">
          <Line>{FROM_NOW[keeps]} Nothing is deleted now.</Line>
          {away.files && keeps !== 'what_it_needs' ?
            <Line>
              {files(away.files)}, {formatBytes(away.bytes)}, {away.files === 1 ? 'is' : 'are'} only in the bucket by now and {away.files === 1 ? 'stays' : 'stay'} there: a sync doesn’t download {away.files === 1 ? 'it' : 'them'} again. Choose “{SETTING_NAME.keep}” to get {away.files === 1 ? 'it' : 'them'} back.
            </Line>
          : null}
          {above.map(([from, setting]) => (
            <Line key={from}>{from === '/' ? 'The rest of the vault' : `The rest of “${from}”`} stays set to “{SETTING_NAME[setting]}”.</Line>
          ))}
          {below ? <Line>Items inside with a setting of their own keep it.</Line> : null}
        </div>}
      <InlineError error={error} className="mt-3" />
    </DialogContent>
  )
}
