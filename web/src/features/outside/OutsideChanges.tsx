'use client'

import React, { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { invalidate, useWs, wsKey } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { ClockIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime, formatInt } from '@/lib/format'
import { cn } from '@/util/cn'
import { parentOf } from '@/features/files/paths'
import { confirmed } from '@/features/trash/confirmed'
import { copyTitle, VaultLink } from '@/features/vaults/progress/parts'
import Link from 'next/link'
import { Notice } from '@/features/recovery/shared'
import {
  adviceText,
  fileNote,
  headline,
  holdText,
  jab,
  keptText,
  kinds,
  missingText,
  trashText,
  untilText,
  filesText,
  WHAT,
  type OutsideDecision,
  type OutsideEvent,
  type OutsideFile,
  type OutsideOften,
} from '@/models/outside'

const PAGE = 50
const ADVICE_KEY = 'vh.outside.advice' // stays when somebody signs out
const adviceDismissed = (): ReadonlySet<number> => {
  try {
    return new Set(JSON.parse(localStorage.getItem(ADVICE_KEY) ?? '[]') as number[])
  } catch {
    return new Set()
  }
}
const POLL_MS = 60_000

const time = new Intl.DateTimeFormat(undefined, { timeStyle: 'short' })
const day = new Intl.DateTimeFormat(undefined, { weekday: 'long' })
const sameDay = (a: Date, b: Date) => a.toDateString() === b.toDateString()

// "today at 14:02", "tomorrow at 14:02", "on Friday at 14:02".
const whenText = (at: number, now = new Date()) => {
  const then = new Date(at * 1000)
  const tomorrow = new Date(now)
  tomorrow.setDate(now.getDate() + 1)
  return sameDay(then, now) ? `today at ${time.format(then)}`
    : sameDay(then, tomorrow) ? `tomorrow at ${time.format(then)}`
    : `on ${day.format(then)} at ${time.format(then)}`
}
const spanText = (from: number, to: number) => {
  const a = new Date(from * 1000)
  const b = new Date(to * 1000)
  return to - from < 60 ? formatDateTime(from * 1000) : `${formatDateTime(from * 1000)} to ${sameDay(a, b) ? time.format(b) : formatDateTime(to * 1000)}`
}

// Sync page and a vault's Sync & cost tab: what somebody changed in a bucket without Vaulthalla, with the versions this
// server kept, until a person decides (ops::outside). Shows nothing while there is nothing.
export const OutsideChanges = ({ vaultId }: { vaultId?: number }) => {
  const list = useWs('sync.outside.list', vaultId === undefined ? {} : { vault_id: vaultId }, { retry: false, refetchInterval: POLL_MS })
  const events = list.data?.events ?? []
  const [dismissed, setDismissed] = useState<ReadonlySet<number>>(adviceDismissed)
  const advice = (list.data?.often ?? []).filter(o => !dismissed.has(o.vault_id))
  const dismiss = (id: number) => {
    const next = new Set([...adviceDismissed(), id])
    localStorage.setItem(ADVICE_KEY, JSON.stringify([...next]))
    setDismissed(next)
  }
  if (!events.length)
    return advice.length ? (
      <div>
        {advice.map(o => (
          <Advice key={o.vault_id} vault={o} onDismiss={() => dismiss(o.vault_id)} />
        ))}
      </div>
    ) : null
  return (
    <Panel
      id="outside"
      title="Changed outside Vaulthalla"
      description="Somebody changed these files in the bucket itself. The vault followed. Which version should stay?">
      <ul className="divide-y divide-line/60" data-testid="outside-changes">
        {events.map(event => (
          <Event key={event.id} event={event} named={vaultId === undefined} />
        ))}
      </ul>
      {advice.map(o => (
        <Advice key={o.vault_id} vault={o} onDismiss={() => dismiss(o.vault_id)} />
      ))}
    </Panel>
  )
}

// Said once per vault: dismissed, it doesn't come back in this browser.
const Advice = ({ vault, onDismiss }: { vault: OutsideOften; onDismiss: () => void }) => (
  <div className="mt-3" data-testid="outside-advice"><Notice>
    {adviceText(vault)}{' '}
    <span className="inline-flex gap-3">
      <Link href={`/vaults/${vault.vault_id}/sync`} className="text-accent-text hover:underline">
        Open its sync settings
      </Link>
      <button type="button" className="text-fg-subtle hover:text-fg hover:underline" onClick={onDismiss}>
        Leave it as it is
      </button>
    </span>
  </Notice></div>
)

const Event = ({ event, named }: { event: OutsideEvent; named: boolean }) => {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<OutsideDecision | 'hold' | null>(null)
  const [error, setError] = useState<unknown>(null)
  const pressing = event.large || event.ends_at !== null

  const run = async (what: OutsideDecision | 'hold', action: () => Promise<void>) => {
    setBusy(what)
    setError(null)
    try {
      await action()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(null)
      await Promise.all([invalidate('sync.outside.list'), invalidate('sync.outside.files'), invalidate('trash.list'), invalidate('fs.dir.list')])
    }
  }
  const decide = (decision: OutsideDecision, ids?: number[]) =>
    run(decision, async () => {
      let done = 0
      let same = 0
      const went = await confirmed('outside_upload', { title: 'Bring your versions back?', confirmLabel: 'Bring mine back' }, async confirm => {
        // An answer comes within about 20 seconds; the rest is asked for again. It was confirmed as a whole.
        let left = ids
        let errors: { path: string; error: string }[] = []
        for (let first = true; ; first = false) {
          const { result } = await api.send('sync.outside.decide', {
            event_id: event.id,
            ...(left ? { ids: left } : {}),
            decision,
            confirm: confirm || !first,
          })
          done += result.files
          same += result.no_version
          errors = left ? [...errors, ...result.errors] : result.errors // all of an event tries again what failed before
          if (!result.left || !result.files) break
          if (left) left = left.slice(left.length - result.left)
        }
        for (const failed of errors.slice(0, 5)) notify.error(`${failed.path}: ${failed.error}`)
        if (errors.length > 5) notify.error(`${formatInt(errors.length - 5)} more files could not be decided`)
      })
      if (same) notify.info(`${filesText(same)} ${same === 1 ? 'stays as it is' : 'stay as they are'}`, 'This server has no other version of them.')
      done -= same
      if (!went || done <= 0) return
      const n = filesText(done)
      if (decision === 'keep') notify.success(`${n}: the change stays`, event.trash_room_bytes === null ? 'Your versions are in the trash now, in case you change your mind.' : 'Of your versions, the trash keeps what fits.')
      else notify.success(`${n}: ${decision === 'mine' ? 'your version is back' : 'now the bucket’s version'}`, 'What it replaced is in the trash.')
    })
  const hold = () =>
    run('hold', async () => {
      await api.send('sync.outside.hold', { event_id: event.id })
      notify.success('Your versions stay until you decide')
    })

  const facts = [kinds(event), keptText(event, formatBytes), untilText(event, formatBytes)].filter(Boolean).join(' ')
  const aside = jab(event)
  const room = [holdText(event, formatBytes), event.may_decide ? trashText(event, formatBytes) : ''].filter(Boolean)
  return (
    <li className="py-4 first:pt-1 last:pb-0">
      <p className="text-xs text-fg-subtle">
        {named ? (
          <>
            <span className="font-medium text-fg-muted">
              <VaultLink id={event.vault_id} name={event.vault_name} />
            </span>
            {' · '}
          </>
        ) : null}
        {copyTitle({ name: event.remote_name, provider: event.provider, storage_tier: null })}
        {event.bucket ? <span className="font-mono"> {event.bucket}</span> : null}
        {' · '}
        {spanText(event.started_at, event.last_at)}
      </p>
      <p className={cn('mt-1 text-[15px] font-medium', pressing ? 'text-warn' : 'text-fg')}>{headline(event)}</p>
      <p className="mt-1 max-w-3xl text-sm text-fg-muted">{facts}</p>
      {missingText(event).map(line => (
        <p key={line} className="mt-1 max-w-3xl text-sm text-fg-muted">
          {line}
        </p>
      ))}
      {aside ? <p className="mt-1 text-sm text-fg-subtle">{aside}</p> : null}
      {event.ends_at !== null && event.kept_files ? (
        <p className="mt-2 inline-flex items-center gap-1.5 text-sm font-medium text-warn">
          <ClockIcon aria-hidden className="size-3.5" />
          Decide {whenText(event.ends_at).replace(' at ', ' before ')}. After that they are gone.
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        {event.may_decide ? (
          <>
            <Button size="sm" variant={pressing ? 'primary' : 'secondary'} loading={busy === 'mine'} disabled={busy !== null || !event.kept_files} onClick={() => void decide('mine')}>
              Bring mine back
            </Button>
            <Button size="sm" variant="secondary" loading={busy === 'keep'} disabled={busy !== null} onClick={() => void decide('keep')}>
              {event.files === 1 ? 'Keep the change' : 'Keep the changes'}
            </Button>
            {event.ends_at !== null && event.can_hold ? (
              <Button size="sm" variant="secondary" loading={busy === 'hold'} disabled={busy !== null} onClick={() => void hold()}>
                Keep until I decide
              </Button>
            ) : null}
          </>
        ) : null}
        <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? 'Hide the files' : event.may_decide && event.files > 1 ? 'Decide one by one' : 'Show the files'}
        </Button>
      </div>
      {room.length ? <p className="mt-2 max-w-3xl text-sm text-fg-muted">{room.join(' ')}</p> : null}
      <InlineError error={error} className="mt-2" />
      {open ? <Files event={event} busy={busy !== null} onDecide={(decision, ids) => void decide(decision, ids)} /> : null}
    </li>
  )
}

const Files = ({ event, busy, onDecide }: { event: OutsideEvent; busy: boolean; onDecide: (decision: OutsideDecision, ids: number[]) => void }) => {
  const [selected, setSelected] = useState<ReadonlySet<number>>(new Set())
  const list = useInfiniteQuery({
    queryKey: [...wsKey('sync.outside.files', { event_id: event.id }), 'pages'],
    queryFn: ({ pageParam, signal }) => api.send('sync.outside.files', { event_id: event.id, offset: pageParam, limit: PAGE }, { signal }),
    initialPageParam: 0,
    getNextPageParam: last => (last.offset + last.files.length < last.total && last.files.length ? last.offset + last.files.length : undefined),
    retry: false,
  })
  const items = list.data?.pages.flatMap(p => p.files) ?? []
  const chosen = items.filter(f => selected.has(f.id))
  const total = list.data?.pages[0]?.total ?? 0
  const toggle = (id: number, on: boolean) =>
    setSelected(old => {
      const next = new Set(old)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })
  if (list.isPending) return <div className="skeleton mt-3 h-24" />
  if (list.error) return <InlineError error={list.error} className="mt-3" />
  return (
    <div className="mt-3 rounded-control border border-line" data-testid="outside-files">
      <ul className="divide-y divide-line/60">
        {items.map(file => (
          <FileRow key={file.id} file={file} selected={selected.has(file.id)} onSelect={event.may_decide ? on => toggle(file.id, on) : undefined} busy={busy} onTheirs={() => onDecide('theirs', [file.id])} />
        ))}
      </ul>
      {list.hasNextPage || chosen.length ? (
        <div className="flex flex-wrap items-center gap-2 border-t border-line/60 px-3 py-2">
          <span className="mr-auto text-xs text-fg-subtle">
            {chosen.length ? `${formatInt(chosen.length)} selected` : `${formatInt(items.length)} of ${formatInt(total)} files`}
          </span>
          {chosen.length ? (
            <>
              <Button size="sm" variant="secondary" disabled={busy || !chosen.some(f => f.state === 'kept')} onClick={() => onDecide('mine', chosen.map(f => f.id))}>
                Bring mine back
              </Button>
              <Button size="sm" variant="secondary" disabled={busy} onClick={() => onDecide('keep', chosen.map(f => f.id))}>
                {chosen.length === 1 ? 'Keep the change' : 'Keep the changes'}
              </Button>
            </>
          ) : null}
          {list.hasNextPage ? (
            <Button size="sm" variant="ghost" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
              Show more
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

const side = (label: string, version: OutsideFile['mine'], gone: string) =>
  version ? `${label}: ${formatBytes(version.bytes)}, ${formatDateTime(version.modified_at * 1000)}` : `${label}: ${gone}`

const FileRow = ({
  file,
  selected,
  onSelect,
  onTheirs,
  busy,
}: {
  file: OutsideFile
  selected: boolean
  onSelect?: (on: boolean) => void
  onTheirs: () => void
  busy: boolean
}) => {
  const name = file.path.split('/').pop() ?? file.path
  const note = fileNote(file)
  return (
    <li className="flex items-start gap-3 px-3 py-2.5">
      {onSelect ? <Checkbox className="mt-0.5" checked={selected} onCheckedChange={onSelect} aria-label={`Select ${name}`} /> : null}
      <div className="grid min-w-0 flex-1 gap-x-6 gap-y-1.5 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_10rem]">
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-fg">{name}</p>
          <p className="truncate text-xs text-fg-subtle">{parentOf(file.path)}</p>
        </div>
        <div className="min-w-0 text-xs text-fg-muted tabular">
          <p>{side('Yours', file.mine, 'none')}</p>
          <p>{side('In the bucket', file.theirs, 'deleted')}</p>
          {note ? <p className="text-fg-subtle">{note}</p> : null}
        </div>
        <div className="flex flex-wrap items-center gap-1.5 md:flex-col md:items-end">
          <Badge tone={file.what === 'deleted' ? 'warn' : file.what === 'both' ? 'accent' : 'neutral'}>{WHAT[file.what]}</Badge>
          {onSelect && file.now === 'server' && file.state === 'kept' ? (
            <Button size="sm" variant="ghost" disabled={busy} onClick={onTheirs}>
              Use the bucket’s
            </Button>
          ) : null}
        </div>
      </div>
    </li>
  )
}
