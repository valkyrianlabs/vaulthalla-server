'use client'

import React, { useDeferredValue, useEffect, useId, useMemo, useRef, useState } from 'react'
import { useQueries, useQuery, type UseQueryResult } from '@tanstack/react-query'
import { useVirtualizer } from '@tanstack/react-virtual'
import { cn } from '@/util/cn'
import { formatBytes, formatDate } from '@/lib/format'
import { errorMessage } from '@/lib/ws/errors'
import { Checkbox } from '@/components/ui/Choice'
import { Kbd } from '@/components/ui/Badge'
import { Input } from '@/components/ui/Field'
import { Spinner } from '@/components/ui/Spinner'
import { ChevronRightIcon, MagnifyingGlassIcon, XmarkIcon } from '@/components/ui/icons'
import { FileIcon } from '@/features/files/FileIcon'
import { parentOf, sortEntries, type Entry } from '@/features/files/entries'
import type { FsSource, Listing } from '@/features/files/source'
import { checkOf, countFiles, inherited, pickedOf, setEntry, type Selection } from '@/features/packages/selection'

const ROW = 38
const INDENT = 20

type SortKey = 'name' | 'size' | 'modified'

type Row =
  | { type: 'entry'; key: string; entry: Entry; level: number; position: number; siblings: number }
  | { type: 'note'; key: string; level: number; text: string; retry?: () => void; busy?: boolean }

// Outside the component, and only what the tree shows: the rows are sorted again when a listing changed, not on each render.
const settled = (results: UseQueryResult<Listing>[]) => results.map(({ data, error, isPending, refetch }) => ({ data, error, isPending, refetch }))

export interface VaultSearch {
  // Entries anywhere in the vault whose name holds every word of `query`, best matches first.
  search: (query: string, signal?: AbortSignal) => Promise<{ entries: Entry[]; more: boolean }>
}

// The vault as one tree with boxes: folders open in place, a box takes a file, or a folder with everything in it. Only
// the rows on screen exist, so a folder of thousands of files stays quick. The whole tree is one tab stop
// (aria-activedescendant); its keys are the ones of every file tree.
export const VaultTree = ({
  source,
  search,
  selection,
  onChange,
  startPath,
  className,
}: {
  source: FsSource
  search: VaultSearch['search']
  selection: Selection
  onChange: (selection: Selection) => void
  startPath?: string
  className?: string
}) => {
  const uid = useId()
  const scroller = useRef<HTMLDivElement>(null)
  const searchBox = useRef<HTMLInputElement>(null)
  const typed = useRef({ text: '', at: 0 })
  const [open, setOpen] = useState<Set<string>>(() => new Set(ancestorsOf(startPath)))
  const [active, setActive] = useState<string | null>(null)
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'name', dir: 'asc' })
  const [query, setQuery] = useState('')
  const wanted = useDeferredValue(query.trim())
  const searching = wanted.length > 1

  const found = useQuery({
    queryKey: ['package-search', source.key, wanted],
    queryFn: ({ signal }) => search(wanted, signal),
    enabled: searching,
    placeholderData: previous => previous,
    staleTime: 10_000,
  })

  const folders = useMemo(() => ['/', ...open], [open])
  const { data: match, error: failure, isPending: looking, refetch: lookAgain } = found
  const listings = useQueries({
    queries: folders.map(path => ({
      queryKey: ['fs', source.key, path],
      queryFn: ({ signal }: { signal: AbortSignal }): Promise<Listing> => source.list(path, signal),
      staleTime: 10_000,
    })),
    combine: settled,
  })

  const rows = useMemo(() => {
    const out: Row[] = []
    if (searching) {
      const entries = match?.entries ?? []
      entries.forEach((entry, i) => out.push({ type: 'entry', key: entry.path, entry, level: 1, position: i + 1, siblings: entries.length }))
      if (looking) out.push({ type: 'note', key: 'searching', level: 1, text: 'Searching…', busy: true })
      else if (failure) out.push({ type: 'note', key: 'failed', level: 1, text: errorMessage(failure), retry: () => void lookAgain() })
      else if (!entries.length) out.push({ type: 'note', key: 'nothing', level: 1, text: `Nothing in ${source.rootLabel} is called “${wanted}”` })
      else if (match?.more) out.push({ type: 'note', key: 'more', level: 1, text: 'There is more. Type a little more of the name.' })
      return out
    }
    const byPath = new Map(folders.map((path, i) => [path, listings[i]]))
    const walk = (path: string, level: number) => {
      const listing = byPath.get(path)
      if (!listing || listing.isPending) out.push({ type: 'note', key: `${path}:loading`, level, text: 'Loading…', busy: true })
      else if (listing.error) out.push({ type: 'note', key: `${path}:failed`, level, text: errorMessage(listing.error), retry: () => void listing.refetch() })
      else if (!listing.data?.entries.length) out.push({ type: 'note', key: `${path}:empty`, level, text: path === '/' ? 'This vault is empty' : 'Empty folder' })
      else {
        const entries = sortEntries(listing.data.entries, sort.key, sort.dir)
        entries.forEach((entry, i) => {
          out.push({ type: 'entry', key: entry.path, entry, level, position: i + 1, siblings: entries.length })
          if (entry.kind === 'dir' && open.has(entry.path)) walk(entry.path, level + 1)
        })
      }
    }
    walk('/', 1)
    return out
  }, [searching, match, failure, looking, lookAgain, folders, listings, open, sort, source.rootLabel, wanted])

  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => ROW, overscan: 10, getItemKey: i => rows[i].key })
  const items = virtualizer.getVirtualItems()

  const activeIndex = rows.findIndex(r => r.type === 'entry' && r.key === active)
  const firstEntry = rows.findIndex(r => r.type === 'entry')
  const move = (index: number) => {
    const row = rows[index]
    if (row?.type !== 'entry') return
    setActive(row.key)
    virtualizer.scrollToIndex(index)
  }
  const step = (from: number, by: 1 | -1) => {
    let i = from + by
    while (rows[i] && rows[i].type !== 'entry') i += by
    if (rows[i]) move(i)
  }
  const setFolder = (path: string, on: boolean) =>
    setOpen(current => {
      const next = new Set(current)
      if (on) next.add(path)
      else for (const p of current) if (p === path || p.startsWith(`${path}/`)) next.delete(p)
      return next
    })
  const pick = (entry: Entry) => onChange(setEntry(selection, pickedOf(entry), checkOf(selection, entry) !== 'all'))

  // Shows a found entry where it lives.
  const reveal = (entry: Entry) => {
    setQuery('')
    setOpen(current => new Set([...current, ...ancestorsOf(entry.path)]))
    setActive(entry.path)
    scroller.current?.focus()
  }
  // Follow the active row when the rows around it change (a revealed entry, a folder that just loaded).
  const followed = useRef<string | null>(null)
  useEffect(() => {
    if (activeIndex < 0 || followed.current === active) return
    followed.current = active
    virtualizer.scrollToIndex(activeIndex, { align: 'auto' })
  }, [active, activeIndex, virtualizer])

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.metaKey || event.ctrlKey || event.altKey) return
    const row = rows[activeIndex]
    const entry = row?.type === 'entry' ? row.entry : null
    const page = Math.max(1, Math.floor((scroller.current?.clientHeight ?? 400) / ROW) - 1)
    const handled = () => event.preventDefault()
    switch (event.key) {
      case 'ArrowDown': handled(); return activeIndex < 0 ? move(firstEntry) : step(activeIndex, 1)
      case 'ArrowUp': handled(); return activeIndex < 0 ? move(firstEntry) : step(activeIndex, -1)
      case 'Home': handled(); return move(firstEntry)
      case 'End': handled(); return move(rows.findLastIndex(r => r.type === 'entry'))
      case 'PageDown': handled(); return move(rows.findIndex((r, i) => r.type === 'entry' && i >= Math.min(rows.length - 1, activeIndex + page)))
      case 'PageUp': handled(); return move(rows.findLastIndex((r, i) => r.type === 'entry' && i <= Math.max(0, activeIndex - page)))
      case ' ': handled(); return entry ? pick(entry) : undefined
      case 'Enter':
        handled()
        if (!entry) return
        if (searching) return reveal(entry)
        return entry.kind === 'dir' ? setFolder(entry.path, !open.has(entry.path)) : pick(entry)
      case 'ArrowRight':
        handled()
        if (searching || entry?.kind !== 'dir') return
        return open.has(entry.path) ? step(activeIndex, 1) : setFolder(entry.path, true)
      case 'ArrowLeft':
        handled()
        if (searching || !entry) return
        if (entry.kind === 'dir' && open.has(entry.path)) return setFolder(entry.path, false)
        return move(rows.findIndex(r => r.type === 'entry' && r.key === parentOf(entry.path)))
      case '/': handled(); return searchBox.current?.focus()
      default: {
        // Type the start of a name to jump to it.
        if (event.key.length !== 1) return
        const now = Date.now()
        typed.current = { text: (now - typed.current.at < 700 ? typed.current.text : '') + event.key.toLocaleLowerCase(), at: now }
        const { text } = typed.current
        const from = activeIndex + (text.length === 1 ? 1 : 0)
        const starts = (r: Row) => r.type === 'entry' && r.entry.name.toLocaleLowerCase().startsWith(text)
        const next = rows.findIndex((r, i) => i >= from && starts(r))
        return move(next >= 0 ? next : rows.findIndex(starts))
      }
    }
  }

  const header = (key: SortKey, label: string, className: string) => (
    <button
      type="button"
      onClick={() => setSort(s => ({ key, dir: s.key === key ? (s.dir === 'asc' ? 'desc' : 'asc') : key === 'name' ? 'asc' : 'desc' }))}
      aria-label={`Sort by ${label.toLowerCase()}`}
      aria-pressed={sort.key === key}
      className={cn('inline-flex items-center gap-1 hover:text-fg aria-pressed:text-fg-muted', className)}>
      {label}
      <span aria-hidden className={cn('text-[9px]', sort.key !== key && 'invisible')}>{sort.dir === 'asc' ? '▲' : '▼'}</span>
    </button>
  )

  // The folder the top row is in, once its own row has scrolled away.
  const top = rows[virtualizer.range?.startIndex ?? 0]
  const topFolder = !searching && top?.type === 'entry' && top.level > 1 ? parentOf(top.entry.path) : null

  return (
    <section aria-label={`Files in ${source.rootLabel}`} className={cn('panel flex min-h-0 min-w-0 flex-col overflow-hidden', className)}>
      <div className="relative border-b border-line p-2.5">
        <MagnifyingGlassIcon className="pointer-events-none absolute top-1/2 left-5.5 size-3.5 -translate-y-1/2" aria-hidden />
        <Input
          ref={searchBox}
          type="search"
          aria-label={`Search ${source.rootLabel}`}
          placeholder={`Search ${source.rootLabel}`}
          value={query}
          onChange={e => setQuery(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'ArrowDown') {
              e.preventDefault()
              scroller.current?.focus()
              move(firstEntry)
            } else if (e.key === 'Escape' && query) {
              e.preventDefault()
              setQuery('')
            }
          }}
          className="border-transparent bg-transparent pr-10 pl-9 [&::-webkit-search-cancel-button]:hidden"
        />
        {query ? (
          <button type="button" aria-label="Clear search" onClick={() => setQuery('')} className="absolute top-1/2 right-4 -translate-y-1/2 rounded-md p-1.5 hover:bg-surface-3">
            <XmarkIcon className="size-3.5" aria-hidden />
          </button>
        ) : null}
      </div>
      <div className="flex h-8 shrink-0 items-center gap-3 border-b border-line/60 pr-5 pl-[62px] text-xs text-fg-subtle">
        {searching ? (
          <span className="flex-1 truncate" role="status">
            {found.data && !found.isPending ? `${found.data.entries.length}${found.data.more ? '+' : ''} found` : ' '}
          </span>
        ) : (
          <>
            {header('name', 'Name', '')}
            <span className="flex-1" />
            {header('modified', 'Changed', 'hidden w-28 justify-end lg:inline-flex')}
            {header('size', 'Size', 'w-20 justify-end')}
          </>
        )}
      </div>
      <div className="relative min-h-0 flex-1">
        {topFolder ? (
          <button
            type="button"
            tabIndex={-1}
            onClick={() => move(rows.findIndex(r => r.key === topFolder))}
            className="absolute inset-x-0 top-0 z-10 flex h-7 items-center gap-1.5 border-b border-line bg-surface-solid px-4 text-left text-xs text-fg-subtle hover:text-fg">
            <span className="truncate">{topFolder.split('/').filter(Boolean).join(' › ')}</span>
          </button>
        ) : null}
        <div
          ref={scroller}
          role="tree"
          tabIndex={0}
          aria-label={searching ? 'Search results' : source.rootLabel}
          aria-multiselectable="true"
          aria-activedescendant={activeIndex >= 0 ? `${uid}-${activeIndex}` : undefined}
          onKeyDown={onKeyDown}
          onFocus={() => activeIndex < 0 && firstEntry >= 0 && setActive(rows[firstEntry].key)}
          className="group/tree h-full overflow-y-auto scrollbar-thin focus:outline-none">
          <div className="relative" style={{ height: virtualizer.getTotalSize() }}>
            {items.map(item => {
              const row = rows[item.index]
              const style = { height: ROW, transform: `translateY(${item.start}px)` }
              if (row.type === 'note')
                return (
                  <div key={item.key} role="none" style={{ ...style, paddingLeft: 40 + (row.level - 1) * INDENT }} className="absolute inset-x-0 top-0 flex items-center gap-2.5 pr-4 text-[13px] text-fg-subtle">
                    {row.busy ? <Spinner className="size-3.5" /> : null}
                    <span className="truncate">{row.text}</span>
                    {row.retry ? (
                      <button type="button" onClick={row.retry} className="shrink-0 text-accent-text hover:underline">
                        Try again
                      </button>
                    ) : null}
                  </div>
                )
              const { entry } = row
              const check = checkOf(selection, entry)
              const leftOut = check === 'none' && inherited(selection, entry.path)
              const folder = entry.kind === 'dir'
              const expanded = folder && !searching ? open.has(entry.path) : undefined
              return (
                <div
                  key={item.key}
                  id={`${uid}-${item.index}`}
                  role="treeitem"
                  aria-level={row.level}
                  aria-posinset={row.position}
                  aria-setsize={row.siblings}
                  aria-expanded={expanded}
                  aria-selected={item.index === activeIndex}
                  aria-checked={check === 'some' ? 'mixed' : check === 'all'}
                  aria-label={entry.name}
                  style={{ ...style, paddingLeft: 12 + (row.level - 1) * INDENT }}
                  onClick={() => {
                    setActive(entry.path)
                    if (searching || !folder) pick(entry)
                    else setFolder(entry.path, !open.has(entry.path))
                  }}
                  className={cn(
                    'absolute inset-x-0 top-0 flex cursor-pointer items-center gap-2.5 pr-5 text-sm transition-colors hover:bg-surface-2',
                    check !== 'none' && 'text-fg',
                    item.index === activeIndex && 'group-focus/tree:bg-surface-2 group-focus/tree:shadow-[inset_2px_0_0_var(--accent)]',
                  )}>
                  {searching ? null : (
                    <ChevronRightIcon aria-hidden className={cn('size-3 shrink-0 text-fg-subtle transition-transform', expanded && 'rotate-90', !folder && 'invisible')} />
                  )}
                  <Checkbox
                    tabIndex={-1}
                    aria-hidden
                    checked={check === 'some' ? 'indeterminate' : check === 'all'}
                    onClick={e => e.stopPropagation()}
                    onCheckedChange={() => {
                      setActive(entry.path)
                      pick(entry)
                      scroller.current?.focus({ preventScroll: true })
                    }}
                  />
                  <FileIcon entry={entry} className={cn(leftOut && 'opacity-40')} />
                  <span className={cn('min-w-0 truncate', leftOut && 'text-fg-faint line-through decoration-fg-faint')} title={entry.name}>
                    {entry.name}
                  </span>
                  {searching ? (
                    <button
                      type="button"
                      tabIndex={-1}
                      title="Show it in its folder"
                      onClick={e => {
                        e.stopPropagation()
                        reveal(entry)
                      }}
                      className="min-w-0 shrink-[2] truncate text-xs text-fg-faint hover:text-accent-text hover:underline">
                      {parentOf(entry.path) === '/' ? source.rootLabel : parentOf(entry.path).split('/').filter(Boolean).join(' › ')}
                    </button>
                  ) : null}
                  <span className="flex-1" />
                  {folder && entry.fileCount ? <span className="hidden shrink-0 text-xs text-fg-faint tabular sm:inline">{countFiles(entry.fileCount)}</span> : null}
                  {searching ? null : <span className="hidden w-28 shrink-0 text-right text-xs text-fg-faint tabular lg:inline">{entry.modified ? formatDate(entry.modified) : ''}</span>}
                  <span className="w-20 shrink-0 text-right text-xs text-fg-subtle tabular">{entry.size === null ? '' : formatBytes(entry.size)}</span>
                </div>
              )
            })}
          </div>
        </div>
      </div>
      <div className="hidden items-center gap-4 border-t border-line px-4 py-2 text-xs text-fg-faint md:flex" aria-hidden>
        <span><Kbd>↑</Kbd> <Kbd>↓</Kbd> move</span>
        <span><Kbd>Space</Kbd> pick</span>
        {searching ? <span><Kbd>Enter</Kbd> show in its folder</span> : <span><Kbd>→</Kbd> open a folder</span>}
        <span><Kbd>/</Kbd> search</span>
      </div>
    </section>
  )
}

const ancestorsOf = (path?: string) => {
  const parts = (path ?? '/').split('/').filter(Boolean)
  return parts.map((_, i) => `/${parts.slice(0, i + 1).join('/')}`)
}
