'use client'

import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { invalidate, queryClient } from '@/lib/query'
import { formatBytes, formatDateTime, formatMoney } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { DialogContent } from '@/components/ui/Dialog'
import { Notice } from '@/components/ui/Notice'
import { InlineError } from '@/components/ui/State'
import { Stays } from '@/features/files/server/JobProgress'
import { Line, refusal, stayRows, Waiting, type BodyProps } from '@/features/files/server/parts'
import { STORE_NAME } from '@/models/storedWhere'
import { files, inCloudAlready, mergeStays, sum, sumCosts, type CloudReport } from '@/models/localSpace'

const list = (names: string[]) => names.map(name => `“${name}”`).join(names.length === 2 ? ' and ' : ', ')

// "Store in cloud" for what is at the top of a hybrid vault: said once, briefly, before it is done. The files leave by
// themselves afterwards, so there is no job to watch.
export const StoreInCloud = ({ vault, entries, onClose, title }: BodyProps) => {
  const paths = entries.map(e => e.path)
  const plan = useQuery({
    queryKey: ['server-space', 'cloud', vault.id, paths],
    queryFn: async () => {
      const out: CloudReport[] = []
      for (const path of paths) out.push((await api.send('fs.store.set', { vault_id: vault.id, path, where: 'cloud' })).cloud!)
      return out
    },
    staleTime: 0,
    gcTime: 0,
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const todo = (plan.data ?? []).filter(r => !inCloudAlready(r))

  const apply = async () => {
    setBusy(true)
    setError(null)
    try {
      for (const r of todo)
        await api.send('fs.store.set', { vault_id: vault.id, path: r.view.path, where: 'cloud', apply: true, ...(r.archived ? { archived_ok: true } : {}) })
      onClose()
    } catch (e) {
      setError(new Error(refusal(e)))
    } finally {
      setBusy(false)
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['fs', `vault:${vault.id}`] }),
        invalidate('fs.metadata', 'fs.keep.show', 'fs.local.status'),
      ])
    }
  }

  return (
    <DialogContent
      title={title}
      footer={
        plan.data && !todo.length ?
          <Button variant="primary" onClick={onClose}>Close</Button>
        : <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button variant="primary" loading={busy} disabled={!plan.data} onClick={() => void apply()}>{STORE_NAME.cloud}</Button>
          </>
      }>
      {plan.error ? <InlineError error={new Error(refusal(plan.error))} />
      : !plan.data ? <Waiting text="Looking at the files…" />
      : todo.length ? <Ask reports={todo} folder={entries.some(e => e.kind === 'dir')} />
      : <Already reports={plan.data} />}
      <InlineError error={error} className="mt-3" />
    </DialogContent>
  )
}

const Ask = ({ reports, folder }: { reports: CloudReport[]; folder: boolean }) => {
  const all = sum(reports.map(r => r.files))
  const buckets = reports[0].buckets
  const cost = sumCosts(reports.map(r => r.read_cost))
  const conditions = [...new Set(reports.flatMap(r => r.archived_conditions))]
  // What passes by itself needs no word here; the rest somebody has to change first.
  const lasting = mergeStays(reports.map(r => ({ stays: r.stays.filter(s => !s.waits && s.reason !== 'archived_not_agreed') })))
  const have = buckets.length === 1 ? 'has' : 'have'
  const where = `${buckets.length === 1 ? 'bucket' : 'buckets'} ${list(buckets)}`
  return (
    <div className="space-y-3" data-testid="store-in-cloud">
      <Line>
        {all.files ?
          <>
            {files(all.files)}, <span className="text-fg tabular">{formatBytes(all.bytes)}</span>, {all.files === 1 ? 'leaves' : 'leave'} this server once the {where} {have} {all.files === 1 ? 'it' : 'them'}. The only copy is then at the provider.
          </>
        : folder ? `What you put into it is uploaded, and leaves this server once the ${where} ${have} it. The only copy is then at the provider.`
        : 'There is nothing in it to store.'}
      </Line>
      {!all.files ? null
      : cost === null ? <Line>What it costs to download it again isn’t known.</Line>
      : cost > 0 ? <Line>Downloading all of it again costs about {formatMoney(cost, reports[0].currency ?? 'USD')}.</Line>
      : <Line>The provider doesn’t charge for downloading it again.</Line>}
      {reports.some(r => r.archived) ?
        <Notice className="[&_p+p]:mt-1.5" data-testid="archived">
          <p className="text-fg text-sm font-medium">The files are archived there</p>
          <Line>Opening one takes a restore first, which lasts hours and is billed.</Line>
          {conditions.map(c => <p key={c} className="text-fg-subtle text-xs">{c}</p>)}
        </Notice>
      : null}
      {lasting.length ?
        <div className="space-y-2">
          <p className="text-fg text-sm font-medium">Stays on this server until that is changed</p>
          <Stays groups={stayRows(lasting)} />
        </div>
      : null}
    </div>
  )
}

const Already = ({ reports }: { reports: CloudReport[] }) => {
  const here = sum(reports.map(r => r.on_disk))
  const stays = mergeStays(reports)
  const agreed = reports.length === 1 ? reports[0].view.archived_ok : null
  return (
    <div className="space-y-3" data-testid="store-in-cloud">
      <Line>
        It is stored in the cloud already.
        {agreed ? ` ${agreed.by ?? 'Somebody'} agreed on ${formatDateTime(agreed.at)} that archived copies are enough.` : ''}
      </Line>
      <Line>
        {here.files ?
          `${files(here.files)}, ${formatBytes(here.bytes)}, ${here.files === 1 ? 'is' : 'are'} still on this server and ${here.files === 1 ? 'leaves by itself' : 'leave by themselves'}${stays.length ? ', but for now:' : '.'}`
        : 'None of it is on this server.'}
      </Line>
      {stays.length ? <Stays groups={stayRows(stays)} /> : null}
    </div>
  )
}
