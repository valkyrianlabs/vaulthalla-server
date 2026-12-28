'use client'

import React, { useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { invalidate, queryClient, wsKey } from '@/lib/query'
import { formatBytes, formatDateTime, formatInt, formatRelative } from '@/lib/format'
import { isWsError } from '@/lib/ws/errors'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { Dialog, SheetContent } from '@/components/ui/Dialog'
import { EmptyState, InlineError } from '@/components/ui/State'
import { Spinner } from '@/components/ui/Spinner'
import { notify } from '@/components/ui/Toast'
import { RotateLeftIcon, TrashIcon } from '@/components/ui/icons'
import { parentOf } from '@/features/files/paths'
import { confirmed } from '@/features/trash/confirmed'
import { causeText, contentNote, contentText, keepText, leftText, type TrashItem } from '@/models/trash'

const MOST = 1000

const files = (n: number) => `${formatInt(n)} ${n === 1 ? 'file' : 'files'}`

// A vault's trash (lazy, from Files): deleted and replaced files, how long each still waits, restore and delete.
export default function TrashSheet({ vault, onClose }: { vault: { id: number; name: string }; onClose: () => void }) {
  const [selected, setSelected] = useState<ReadonlySet<number>>(new Set())
  const [busy, setBusy] = useState<'restore' | 'empty' | null>(null)
  const list = useInfiniteQuery({
    queryKey: [...wsKey('trash.list', { vault_id: vault.id }), 'pages'],
    queryFn: async ({ pageParam, signal }) =>
      (await api.send('trash.list', { vault_id: vault.id, before: pageParam }, { signal })).trash,
    initialPageParam: null as number | null,
    getNextPageParam: last => last.next ?? null,
    retry: false,
    staleTime: 0,
    refetchInterval: 60_000,
  })
  const first = list.data?.pages[0]
  const items = useMemo(() => list.data?.pages.flatMap(p => p.items) ?? [], [list.data])

  // What is gone from the list is gone from the selection.
  useEffect(() => {
    setSelected(old => {
      const there = new Set(items.map(i => i.id))
      const kept = [...old].filter(id => there.has(id))
      return kept.length === old.size ? old : new Set(kept)
    })
  }, [items])

  const refresh = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: wsKey('trash.list', { vault_id: vault.id }) }),
      invalidate('fs.dir.list'),
    ])
  }

  const restore = async (ids: number[], inPlace = false) => {
    setBusy('restore')
    let restored = 0
    let put: string | null = null
    const archived: string[] = []
    try {
      let left = ids
      while (left.length) {
        const { result } = await api.send('trash.restore', { vault_id: vault.id, ids: left.slice(0, MOST), ...(inPlace ? { in_place: true } : {}) })
        restored += result.restored
        for (const f of result.files) {
          if (f.error) notify.error(`${f.path}: ${f.error}`)
          if (f.archived) archived.push(f.path)
          if (f.in_place) put = f.restored_to
          else if (f.restored_to && f.restored_to !== f.path)
            notify.info(`${f.path} came back as ${f.restored_to}`, 'Another file has its name now.')
        }
        const next = [...result.left, ...left.slice(MOST)]
        if (next.length >= left.length) break
        left = next
      }
      if (put) notify.success(`${put} has its earlier content again`, 'What it held until now is in the trash.')
      else if (restored) notify.success(restored === 1 ? 'Restored 1 file' : `Restored ${formatInt(restored)} files`)
      if (archived.length)
        notify.info(
          archived.length === 1 ? `${archived[0]} is archived` : `${formatInt(archived.length)} files are archived`,
          'Open one to ask the provider for its content.',
        )
    } catch (e) {
      notify.error(e)
    } finally {
      setBusy(null)
      await refresh()
    }
  }

  const empty = async (ids: number[] | null) => {
    setBusy('empty')
    try {
      let gone = 0
      const done = await confirmed(
        'trash_empty',
        { title: ids ? `Delete ${files(ids.length)} for good?` : 'Empty the trash?', confirmLabel: 'Delete for good' },
        async confirm => {
          const { result } = await api.send('trash.empty', { vault_id: vault.id, ...(ids ? { ids } : { all: true }), confirm })
          gone = result.files
        },
      )
      if (done) notify.success(`Deleted ${files(gone)} for good`)
    } catch (e) {
      notify.error(e)
    } finally {
      setBusy(null)
      await refresh()
    }
  }

  const keep = first?.keep
  const managed = keep?.managed_by ?? null
  const chosen = items.filter(i => selected.has(i.id))
  const toggle = (id: number, on: boolean) =>
    setSelected(old => {
      const next = new Set(old)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })

  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <SheetContent
        title={`Trash of ${vault.name}`}
        description={
          !keep ? 'Deleted and replaced files, until their time is over.'
          : managed ? `${managed}.`
          : keep.seconds === 0 ? 'This vault has no trash: a deleted file is gone with the next sync.'
          : `A deleted or replaced file stays here for ${keepText(keep.seconds)}, then it is gone for good.`
        }
        width="max-w-2xl"
        data-testid="trash"
        footer={
          items.length && !managed ?
            <>
              <span className="text-fg-subtle mr-auto text-sm">
                {chosen.length ?
                  `${formatInt(chosen.length)} selected · ${formatBytes(chosen.reduce((n, i) => n + i.size_bytes, 0))}`
                : `${files(first?.files ?? 0)} · ${formatBytes(first?.bytes ?? 0)}`}
              </span>
              {chosen.length ?
                <>
                  <Button
                    variant="danger"
                    loading={busy === 'empty'}
                    disabled={busy !== null || chosen.length > MOST}
                    onClick={() => void empty(chosen.map(i => i.id))}>
                    Delete for good…
                  </Button>
                  <Button
                    variant="primary"
                    loading={busy === 'restore'}
                    disabled={busy !== null}
                    onClick={() => void restore(chosen.map(i => i.id))}>
                    Restore
                  </Button>
                </>
              : <Button variant="danger" loading={busy === 'empty'} disabled={busy !== null} onClick={() => void empty(null)}>
                  Empty the trash…
                </Button>
              }
            </>
          : undefined
        }>
        {list.isPending ?
          <div className="flex justify-center py-10">
            <Spinner className="size-6" label="Loading the trash" />
          </div>
        : list.error ?
          isWsError(list.error, 'denied') ?
            <EmptyState title="Your role can’t see this vault’s trash" />
          : <InlineError error={list.error} />
        : !items.length ?
          <EmptyState icon={TrashIcon} title="The trash is empty" description="Deleted and replaced files show up here." />
        : <>
            {items.length > 1 && !managed ?
              <label className="text-fg-muted mb-2 flex items-center gap-3 px-3 text-sm">
                <Checkbox
                  checked={selected.size === items.length}
                  onCheckedChange={on => setSelected(on ? new Set(items.map(i => i.id)) : new Set())}
                />
                Select all{list.hasNextPage ? ' shown' : ''}
              </label>
            : null}
            <ul className="space-y-2">
              {items.map(item => (
                <Row
                  key={item.id}
                  item={item}
                  selected={selected.has(item.id)}
                  onSelect={managed ? undefined : on => toggle(item.id, on)}
                  onRestore={managed ? undefined : inPlace => void restore([item.id], inPlace)}
                  busy={busy !== null}
                />
              ))}
            </ul>
            {list.hasNextPage ?
              <Button
                variant="secondary"
                className="mt-3 w-full"
                loading={list.isFetchingNextPage}
                onClick={() => void list.fetchNextPage()}>
                Show more
              </Button>
            : null}
            {first?.unpriced ?
              <p className="text-fg-subtle mt-3 text-xs">{first.unpriced}</p>
            : null}
          </>
        }
      </SheetContent>
    </Dialog>
  )
}

const Row = ({
  item,
  selected,
  onSelect,
  onRestore,
  busy,
}: {
  item: TrashItem
  selected: boolean
  onSelect?: (on: boolean) => void
  onRestore?: (inPlace: boolean) => void
  busy: boolean
}) => {
  const left = leftText(item.seconds_left)
  const content = contentText(item)
  const earlier = contentNote(item)
  return (
    <li className="rounded-control border-line flex items-start gap-3 border px-3 py-2.5" data-testid="trash-item">
      {onSelect ?
        <Checkbox className="mt-1" aria-label={`Select ${item.name}`} checked={selected} onCheckedChange={onSelect} />
      : null}
      <div className="min-w-0 flex-1">
        <p className="text-fg truncate text-sm font-medium" title={item.path}>
          {item.name}
        </p>
        <p className="text-fg-subtle mt-0.5 truncate text-xs" title={parentOf(item.path)}>
          In {parentOf(item.path)}
        </p>
        <p className="text-fg-subtle mt-0.5 text-xs">
          {causeText(item)} <span title={formatDateTime(item.trashed_at)}>{formatRelative(item.trashed_at)}</span> ·{' '}
          {formatBytes(item.size_bytes)}
        </p>
        {earlier ?
          <p className="text-fg-muted mt-1 text-xs">{earlier}</p>
        : null}
        {content ?
          <p className="text-fg-muted mt-1 text-xs">{content}</p>
        : null}
        {item.conditions.map(c => (
          <p key={c} className="text-fg-muted mt-0.5 text-xs">
            {c}
          </p>
        ))}
        {item.name_in_use && !item.earlier_content ?
          <p className="text-fg-muted mt-1 text-xs">Another file has its name now: it comes back beside it.</p>
        : null}
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1.5">
        {left ?
          <Badge tone={(item.seconds_left ?? 0) < 3600 ? 'warn' : 'neutral'}>{left}</Badge>
        : item.undecided ?
          <Link href="/sync" title="Changed in the bucket, not through Vaulthalla. It stays until you decide on the Sync page.">
            <Badge tone="accent">You decide</Badge>
          </Link>
        : null}
        {onRestore ?
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={() => onRestore(Boolean(item.earlier_content && item.file))}>
            <RotateLeftIcon aria-hidden />
            {item.earlier_content && item.file ? 'Put back' : 'Restore'}
          </Button>
        : null}
        {onRestore && item.earlier_content && item.file ?
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRestore(false)}>
            Restore beside it
          </Button>
        : null}
      </div>
    </li>
  )
}
