'use client'

import React, { useCallback, useEffect, useId, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { invalidate, queryClient } from '@/lib/query'
import { formatBytes, formatMoney } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { SwitchRow } from '@/components/ui/Choice'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import type { Entry } from '@/features/files/entries'
import { JobProgress, Stays, useLocalJob } from '@/features/files/server/JobProgress'
import { StoreInCloud } from '@/features/files/server/StoreInCloud'
import { Line, refusal, stayRows, Waiting, type BodyProps } from '@/features/files/server/parts'
import { runItems, type Outcome } from '@/features/files/server/run'
import { STORE_NAME, type Store } from '@/models/storedWhere'
import {
  files,
  mergeSources,
  mergeStays,
  running,
  sum,
  totalCost,
  type FreeReport,
  type KeepReport,
  type LocalJob,
} from '@/models/localSpace'

// The first three are a cache vault's, the others a hybrid one's.
export type ServerAction = 'keep' | 'unkeep' | 'free' | Store

const MOST = 100

const named = (entries: Entry[]) => (entries.length === 1 ? `“${entries[0].name}”` : `${entries.length} items`)

interface Props {
  action: ServerAction
  vault: { id: number; name: string }
  entries: Entry[]
  onClose: () => void
}

const BODIES: Record<ServerAction, { title: (names: string) => string; Body: React.ComponentType<BodyProps> }> = {
  keep: { title: names => `Keep ${names} on this server`, Body: props => <Keep {...props} /> },
  unkeep: { title: names => `Stop keeping ${names} on this server`, Body: props => <Unkeep {...props} /> },
  free: { title: names => `Free this server’s disk of ${names}`, Body: props => <Free {...props} /> },
  disk: { title: names => `Store ${names} on disk`, Body: props => <Keep {...props} hybrid /> },
  cloud: { title: names => `Store ${names} in the cloud`, Body: StoreInCloud },
}

// What it will do first, then the job, then what came of it.
export const ServerSpaceDialog = (props: Props) => {
  const { title: titleOf, Body } = BODIES[props.action]
  const title = titleOf(named(props.entries))
  return (
    <Dialog open onOpenChange={open => !open && props.onClose()}>
      {props.entries.length > MOST ?
        <DialogContent title={title} footer={<Button onClick={props.onClose}>Close</Button>}>
          <p className="text-fg-muted text-sm">Choose at most {MOST} items at a time, or the folder they are in.</p>
        </DialogContent>
      : <Body {...props} title={title} />}
    </Dialog>
  )
}

// Runs the items and holds the state both dialogs show.
const useRun = <R extends { stopped: string | null },>(vaultId: number, paths: string[], start: (path: string) => Promise<{ report: R; job: LocalJob | null }>, reportOf: (job: LocalJob) => R | null) => {
  const [state, setState] = useState<{ job: LocalJob | null; index: number } | null>(null)
  const [outcomes, setOutcomes] = useState<Outcome<R>[] | null>(null)
  const ended = useRef(false)
  useEffect(() => {
    ended.current = false
    return () => {
      ended.current = true
    }
  }, [])
  const run = async () => {
    setState({ job: null, index: 0 })
    const done = await runItems<R>(paths, {
      start,
      reportOf,
      job: async () => (await api.send('fs.local.job.get', { vault_id: vaultId })).job,
      wait: () => new Promise(resolve => setTimeout(resolve, 1000)),
      onJob: (job, index) => setState({ job, index }),
      ended: () => ended.current,
    })
    setOutcomes(done)
    setState(null)
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['fs', `vault:${vaultId}`] }),
      invalidate('fs.metadata', 'fs.local.status', 'fs.local.job.get', 'storage.vault.get'),
    ])
  }
  return { state, outcomes, run, stop: () => (ended.current = true) }
}

const Running = ({ vaultId, state, total, onStop }: { vaultId: number; state: { job: LocalJob | null; index: number }; total: number; onStop: () => void }) =>
  state.job ?
    <JobProgress
      key={state.job.id}
      vaultId={vaultId}
      job={state.job}
      canStop
      onStop={onStop}
      note={
        total > 1 ?
          `Item ${state.index + 1} of ${total}. If you close this window, this item is finished and the rest isn’t started.`
        : 'You can close this window: it goes on. The vault’s settings show how far it is.'
      }
    />
  : <Waiting text="Starting…" />

// Somebody's job is running: nothing else can start in this vault.
const useBusy = (vaultId: number, watch: boolean) => {
  const job = useLocalJob(vaultId, watch).data
  return watch && running(job) ? job : null
}
const Busy = ({ vaultId, job }: { vaultId: number; job: LocalJob }) => (
  <div className="mb-4 space-y-2">
    <p className="text-fg-muted text-sm">This vault does one thing like this at a time. You can start once this has ended:</p>
    <JobProgress vaultId={vaultId} job={job} canStop={false} />
  </div>
)

const Failures = ({ outcomes, of }: { outcomes: Outcome<unknown>[]; of: number }) => {
  const rest = of - outcomes.length
  const failed = outcomes.filter(o => o.error)
  if (!failed.length && !rest) return null
  return (
    <div className="space-y-1">
      {failed.slice(0, 5).map(o => (
        <InlineError key={o.path} error={new Error(outcomes.length > 1 ? `${o.path}: ${refusal(o.error)}` : refusal(o.error))} />
      ))}
      {failed.length > 5 ? <p className="text-fg-subtle text-xs">and {failed.length - 5} more</p> : null}
      {rest ? <Line>{rest === 1 ? 'One item was' : `${rest} items were`} not started.</Line> : null}
    </div>
  )
}

// ---------- keep ----------

// "Keep on server", and "Store on disk" in a hybrid vault: both download what isn't here.
const Keep = ({ vault, entries, onClose, title, hybrid }: BodyProps & { hybrid?: boolean }) => {
  const paths = entries.map(e => e.path)
  const again = hybrid ? STORE_NAME.disk : 'Keep on server'
  const ask = useCallback(
    async (path: string, apply: boolean): Promise<{ report: KeepReport; job: LocalJob | null }> => {
      const at = { vault_id: vault.id, path, apply }
      if (!hybrid) return api.send('fs.keep.set', at)
      const { disk, job } = await api.send('fs.store.set', { ...at, where: 'disk' })
      return { report: disk!, job }
    },
    [vault.id, hybrid],
  )
  const plan = useQuery({
    queryKey: ['server-space', again, vault.id, paths],
    queryFn: async () => {
      const out: KeepReport[] = []
      for (const path of paths) out.push((await ask(path, false)).report)
      return out
    },
    staleTime: 0,
    gcTime: 0,
  })
  const start = useCallback((path: string) => ask(path, true), [ask])
  const { state, outcomes, run, stop } = useRun<KeepReport>(vault.id, paths, start, job => job.keep)
  const busy = useBusy(vault.id, !state && !outcomes)

  const reports = plan.data ?? []
  const wanted = sum(reports.map(r => r.to_fetch))
  const archived = sum(reports.map(r => r.archived))
  const unavailable = sum(reports.map(r => r.unavailable))
  const sources = mergeSources(reports)
  const cost = totalCost(sources)
  const currency = reports.find(r => r.currency)?.currency ?? 'USD'
  const free = reports.length ? Math.min(...reports.map(r => r.free_space)) : 0
  const fits = wanted.bytes <= free

  const got = sum((outcomes ?? []).flatMap(o => (o.report ? [o.report.fetched] : [])))
  const left = sum((outcomes ?? []).flatMap(o => (o.report ? [o.report.left] : [])))
  const lost = (outcomes ?? []).flatMap(o => o.report?.failures ?? [])
  const lostCount = (outcomes ?? []).reduce((n, o) => n + (o.report?.failed ?? 0), 0)
  const stopped = (outcomes ?? []).find(o => o.report?.stopped)?.report?.stopped
  const kept = (outcomes ?? []).filter(o => o.report?.set).length

  return (
    <DialogContent
      title={title}
      description={
        hybrid ?
          'The files stay on this server’s disk, so they open at once. They are in the vault’s buckets as well.'
        : 'Files that are kept are always on this server’s disk, so they open at once. They stay in the vault’s buckets as well.'
      }
      footer={
        outcomes || state ?
          <Button variant={outcomes ? 'primary' : 'ghost'} onClick={onClose}>Close</Button>
        : <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button variant="primary" disabled={!plan.data || !fits || (Boolean(busy) && wanted.files > 0)} onClick={() => void run()}>
              {wanted.files ? `Download ${formatBytes(wanted.bytes)}${hybrid ? '' : ' and keep'}` : again}
            </Button>
          </>
      }>
      {outcomes ?
        <div className="space-y-3" data-testid="server-space-result">
          {kept ? <Line>{got.files ? `Done. This server downloaded ${files(got.files)}, ${formatBytes(got.bytes)}.` : left.files || lostCount ? 'The setting is made.' : 'Done. Everything is on this server and stays there.'}</Line> : null}
          {stopped ? <Line>It ended early: {stopped}.</Line> : null}
          {left.files ? <Line>{files(left.files)}, {formatBytes(left.bytes)}, still {left.files === 1 ? 'has' : 'have'} to be downloaded. Choose “{again}” again to go on.</Line> : null}
          {lostCount ?
            <div>
              <Line>{files(lostCount)} couldn’t be downloaded:</Line>
              <ul className="text-fg-subtle mt-1 space-y-1 text-xs">
                {lost.slice(0, 5).map(f => <li key={f.path} className="break-words">{f.path}: {f.error}</li>)}
              </ul>
            </div>
          : null}
          <Failures outcomes={outcomes} of={paths.length} />
        </div>
      : state ? <Running vaultId={vault.id} state={state} total={paths.length} onStop={stop} />
      : plan.error ? <InlineError error={new Error(refusal(plan.error))} />
      : !plan.data ? <Waiting text="Checking what has to be downloaded…" />
      : <div className="space-y-3">
          {busy && wanted.files > 0 ? <Busy vaultId={vault.id} job={busy} /> : null}
          {wanted.files === 0 ?
            <Line>{archived.files || unavailable.files ? 'There is nothing this server can download now.' : 'Everything is on this server already. Nothing has to be downloaded.'}</Line>
          : <>
              <Line>
                This server downloads {files(wanted.files)}, <span className="text-fg tabular">{formatBytes(wanted.bytes)}</span>.
              </Line>
              <ul className="space-y-1.5">
                {sources.map(s => (
                  <li key={s.name} className="flex items-baseline justify-between gap-4 text-sm">
                    <span className="text-fg-muted min-w-0 truncate">From bucket “{s.name}”</span>
                    <span className="text-fg-subtle tabular shrink-0 text-xs">
                      {formatBytes(s.bytes)} · {s.cost === null ? 'cost not known' : s.cost === 0 ? 'no charge' : `about ${formatMoney(s.cost, currency)}`}
                    </span>
                  </li>
                ))}
              </ul>
              {cost !== null && cost > 0 ? <p className="text-fg-subtle text-xs">The provider bills that. List price, without any free allowance.</p> : null}
              {fits ?
                <p className="text-fg-subtle text-xs">It fits: this vault may store {formatBytes(free)} more on this server.</p>
              : <InlineError error={new Error(`It doesn’t fit: this vault may only store ${formatBytes(free)} more on this server.`)} />}
            </>}
          {archived.files ?
            <Line>{files(archived.files)}, {formatBytes(archived.bytes)}, {archived.files === 1 ? 'is' : 'are'} archived in the cloud and {archived.files === 1 ? 'isn’t' : 'aren’t'} downloaded. {archived.files === 1 ? 'It has' : 'They have'} to be restored first (vh fs restore).</Line>
          : null}
          {unavailable.files ? <Line>{files(unavailable.files)} can’t be read from any bucket now.</Line> : null}
        </div>}
    </DialogContent>
  )
}

// ---------- stop keeping ----------

const Unkeep = ({ vault, entries, onClose, title }: BodyProps) => {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const paths = entries.map(e => e.path)
  const views = useQuery({
    queryKey: ['server-space', 'show', vault.id, paths],
    queryFn: () => Promise.all(paths.map(async path => (await api.send('fs.keep.show', { vault_id: vault.id, path })).view)),
    staleTime: 0,
    gcTime: 0,
  })
  const above = [...new Set((views.data ?? []).flatMap(v => (v.kept && v.from !== null && v.from !== v.path ? [v.from] : [])))]
  const below = (views.data ?? []).some(v => v.below.some(b => b.keep))

  const apply = async () => {
    setBusy(true)
    setError(null)
    try {
      for (const view of views.data ?? []) {
        const at = { vault_id: vault.id, path: view.path }
        let kept = view.kept
        if (view.from === view.path) kept = (await api.send('fs.keep.clear', at)).view.kept
        // A folder above is kept: only a setting of its own lets this one go.
        if (kept) await api.send('fs.keep.set', { ...at, keep: false, apply: true })
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['fs', `vault:${vault.id}`] }),
        invalidate('fs.metadata', 'fs.local.status'),
      ])
      onClose()
    } catch (e) {
      setError(new Error(refusal(e)))
    } finally {
      setBusy(false)
    }
  }

  return (
    <DialogContent
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!views.data} onClick={() => void apply()}>Stop keeping</Button>
        </>
      }>
      {views.error ? <InlineError error={new Error(refusal(views.error))} />
      : !views.data ? <Waiting text="Looking at the setting…" />
      : <div className="space-y-3">
          <Line>Nothing is deleted now. The files may leave this server’s disk when you free space, or when the vault’s limit needs it. They stay in the vault’s buckets.</Line>
          {above.map(from => <Line key={from}>{from === '/' ? 'The rest of the vault' : `The rest of “${from}”`} is still kept.</Line>)}
          {below ? <Line>Items inside with a setting of their own are still kept.</Line> : null}
        </div>}
      <InlineError error={error} className="mt-3" />
    </DialogContent>
  )
}

// ---------- free ----------

const Free = ({ vault, entries, onClose, title }: BodyProps) => {
  const ids = useId()
  const [archivedOk, setArchivedOk] = useState(false)
  const [typed, setTyped] = useState('')
  const paths = entries.map(e => e.path)
  const plan = useQuery({
    queryKey: ['server-space', 'free', vault.id, archivedOk, paths],
    queryFn: async () => {
      const out: FreeReport[] = []
      for (const path of paths) out.push((await api.send('fs.free', { vault_id: vault.id, path, archived_ok: archivedOk })).report)
      return out
    },
    staleTime: 0,
    gcTime: 0,
  })
  const reports = plan.data ?? []
  const goes = sum(reports.map(r => r.goes))
  const here = sum(reports.map(r => r.on_disk))
  const stays = mergeStays(reports)
  const archivedOnly = sum(reports.map(r => r.archived_only))
  const conditions = [...new Set(reports.flatMap(r => r.archived_conditions))]
  const readBack = sum(reports.map(r => r.read_back))
  const readBackCosts = reports.filter(r => r.read_back.files > 0).map(r => r.read_back_cost)
  const readBackCost = readBackCosts.some(c => c === null) ? null : readBackCosts.reduce((n, c) => n + Number(c), 0)
  const currency = reports.find(r => r.currency)?.currency ?? 'USD'
  // The daemon asks for the vault's name whenever archived copies are accepted.
  const confirm = archivedOk ? { archived_ok: true, confirm: typed } : {}

  const { state, outcomes, run, stop } = useRun<FreeReport>(
    vault.id,
    paths,
    path => api.send('fs.free', { vault_id: vault.id, path, apply: true, ...confirm }),
    job => job.free,
  )
  const busy = useBusy(vault.id, !state && !outcomes)
  const offerArchived = archivedOk || stays.some(s => s.reason === 'archived')

  const freed = sum((outcomes ?? []).flatMap(o => (o.report ? [o.report.freed] : [])))
  const stayed = mergeStays((outcomes ?? []).flatMap(o => (o.report ? [o.report] : [])))
  const left = (outcomes ?? []).reduce((n, o) => n + (o.report?.left ?? 0), 0)
  const stopped = (outcomes ?? []).find(o => o.report?.stopped)?.report?.stopped

  return (
    <DialogContent
      title={title}
      description="The files stay in the vault and in its buckets. Opening one later downloads it to this server again."
      footer={
        outcomes || state ?
          <Button variant={outcomes ? 'primary' : 'ghost'} onClick={onClose}>Close</Button>
        : <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!plan.data || !goes.files || Boolean(busy) || (archivedOk && typed !== vault.name)}
              onClick={() => void run()}>
              {goes.files ? `Free ${formatBytes(goes.bytes)}` : 'Free space'}
            </Button>
          </>
      }>
      {outcomes ?
        <div className="space-y-3" data-testid="server-space-result">
          {outcomes.some(o => o.report) ? <Line>{freed.files ? `Freed ${formatBytes(freed.bytes)}. ${files(freed.files)} ${freed.files === 1 ? 'is' : 'are'} no longer on this server’s disk.` : 'Nothing was freed.'}</Line> : null}
          {stopped ? <Line>It ended early: {stopped}.{left ? ` ${files(left)} ${left === 1 ? 'was' : 'were'} not looked at.` : ''}</Line> : null}
          {stayed.length ?
            <div className="space-y-2">
              <p className="text-fg text-sm font-medium">Stayed on this server</p>
              <Stays groups={stayRows(stayed)} />
            </div>
          : null}
          <Failures outcomes={outcomes} of={paths.length} />
        </div>
      : state ? <Running vaultId={vault.id} state={state} total={paths.length} onStop={stop} />
      : plan.error ? <InlineError error={new Error(refusal(plan.error))} />
      : !plan.data ? <Waiting text="Checking what can go…" />
      : <div className="space-y-4">
          {busy ? <Busy vaultId={vault.id} job={busy} /> : null}
          <Line>
            {here.files === 0 ? 'None of it is on this server’s disk.'
            : goes.files === 0 ? 'Nothing can go now.'
            : <>
                {files(goes.files)} can go: <span className="text-fg tabular">{formatBytes(goes.bytes)}</span>. Before a copy is deleted, the server makes sure the buckets have the file.
              </>}
          </Line>
          {readBack.files ?
            <Line>
              To make sure, it may have to download {files(readBack.files)}, {formatBytes(readBack.bytes)}, once
              {readBackCost === null ? ' (cost not known)' : readBackCost > 0 ? `, for at most ${formatMoney(readBackCost, currency)}` : ''}.
            </Line>
          : null}
          {stays.length ?
            <div className="space-y-2">
              <p className="text-fg text-sm font-medium">Stays on this server</p>
              <Stays groups={stayRows(stays)} />
            </div>
          : null}
          {offerArchived ?
            <div className="space-y-3">
              <SwitchRow
                id={`${ids}-archived`}
                label="Also free files whose other copies are all archived"
                hint="Opening one of them then needs a restore, which takes hours and is billed."
                checked={archivedOk}
                onCheckedChange={value => {
                  setArchivedOk(value)
                  setTyped('')
                }}
              />
              {archivedOk ?
                <>
                  {archivedOnly.files ? <Line>That is {files(archivedOnly.files)}, {formatBytes(archivedOnly.bytes)}.</Line> : null}
                  {conditions.map(c => <p key={c} className="text-fg-subtle text-xs">{c}</p>)}
                  <Field label={`Type the vault’s name, ${vault.name}, to confirm`} htmlFor={`${ids}-name`}>
                    <Input id={`${ids}-name`} value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
                  </Field>
                </>
              : null}
            </div>
          : null}
        </div>}
    </DialogContent>
  )
}
