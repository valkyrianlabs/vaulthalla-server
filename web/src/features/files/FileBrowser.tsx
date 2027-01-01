'use client'

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useWindowVirtualizer } from '@tanstack/react-virtual'
import { cn } from '@/util/cn'
import { queryClient } from '@/lib/query'
import { formatBytes, formatDateTime, formatRelative, formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { IconButton } from '@/components/ui/IconButton'
import { Input } from '@/components/ui/Field'
import { Checkbox } from '@/components/ui/Choice'
import { ContextMenu, DropdownMenu, type MenuEntry } from '@/components/ui/Menu'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Spinner } from '@/components/ui/Spinner'
import { confirm } from '@/components/ui/Confirm'
import { arrive } from '@/components/ui/arrive'
import { Leaves } from '@/components/ui/Leaves'
import { RollingText } from '@/components/ui/RollingText'
import { notify } from '@/components/ui/Toast'
import {
  ArrowsRotateIcon,
  ArrowsUpDownLeftRightIcon,
  ChevronRightIcon,
  ClockIcon,
  CopyIcon,
  DownloadIcon,
  EllipsisIcon,
  EyeIcon,
  FileArrowUpIcon,
  FolderOpenIcon,
  FilterIcon,
  FolderPlusIcon,
  GiftIcon,
  Grid2Icon,
  HardDriveIcon,
  HouseIcon,
  ListIcon,
  MagnifyingGlassIcon,
  PenIcon,
  ShareNodesIcon,
  TrashIcon,
  UploadIcon,
  XmarkIcon,
} from '@/components/ui/icons'
import { useUiPrefs } from '@/components/shell/uiPrefs'
import {
  baseName,
  joinPath,
  normalizePath,
  parentOf,
  pathSegments,
  sortEntries,
  type Entry,
} from '@/features/files/entries'
import type { FsSource, Listing } from '@/features/files/source'
import { FileIcon } from '@/features/files/FileIcon'
import { useFollowedVault } from '@/features/files/follow'
import { thumbnailSizeFor, useThumbnails } from '@/features/files/thumbnails'
import { startDownload, startUpload, type PickedFile } from '@/features/files/transfers'
import { collectDropped, collectPicked } from '@/features/files/drop'
import dynamic from 'next/dynamic'

// Dialogs load the first time they're needed.
const NameDialog = dynamic(() => import('@/features/files/dialogs').then(m => m.NameDialog), { ssr: false })
const DestinationDialog = dynamic(() => import('@/features/files/dialogs').then(m => m.DestinationDialog), {
  ssr: false,
})
const PreviewSheet = dynamic(() => import('@/features/files/PreviewSheet').then(m => m.PreviewSheet), { ssr: false })

type SortKey = 'name' | 'size' | 'modified'

// Where an entry, or the opened folder, is stored (features/files/server/ServerMark): the console's alone.
type Mark = React.ComponentType<{ entry: Entry }>
type Note = React.ComponentType<{ folder: Entry }>

export interface FileBrowserProps {
  source: FsSource
  path: string
  onNavigate: (path: string) => void
  // Rendered left of the breadcrumbs (e.g. the vault switcher).
  leading?: React.ReactNode
  // Beside the path (a protected vault's lock state).
  status?: React.ReactNode
  onShare?: (target: Entry) => void
  // Console only: puts files and folders into a new package.
  onPack?: { label: string; start: (targets: Entry[]) => void }
  // Console only (FilesPage): opens the recovery history of a file or folder. Share pages never pass it.
  onRecoveryHistory?: (target: Entry) => void
  // Console only: opens the vault's trash.
  onTrash?: () => void
  // Console only: where these are stored, or what of them stays on this server's disk (FilesPage). No entries: nothing to offer.
  serverActions?: (targets: Entry[]) => MenuEntry[]
  ServerMark?: Mark
  FolderNote?: Note
  className?: string
}

export const listingKey = (source: FsSource, path: string) => ['fs', source.key, normalizePath(path)] as const

const ROW_HEIGHT = 52
const TILE_ROW_HEIGHT = 196

// What was last on screen. Not in the component: a folder has its own address, and with it its own page.
let lastShown: { source: string; path: string; view: string } | null = null

// More new ones than this are not one thing somebody did.
const MOST_ADDED = 20

// What was not in this folder a moment ago: an upload, a copy, a new folder. Only for a moment, so that scrolling it out of sight
// and back doesn't play it again.
const useAdded = (folder: string, entries: Entry[] | undefined) => {
  const [seen, setSeen] = useState<{ folder: string; entries: Entry[] | undefined; added: ReadonlySet<string> }>({ folder, entries, added: new Set() })
  if (entries && (seen.entries !== entries || seen.folder !== folder)) {
    const before = seen.folder === folder && seen.entries ? new Set(seen.entries.map(e => e.key)) : null
    const added = before ? entries.filter(e => !before.has(e.key)).map(e => e.key) : []
    // Several uploads end one after the other: the earlier ones stay lit for their own time.
    setSeen({ folder, entries, added: new Set(before && added.length <= MOST_ADDED ? [...seen.added, ...added] : []) })
  }
  const { added } = seen
  useEffect(() => {
    if (!added.size) return
    const timer = setTimeout(() => setSeen(now => (now.added === added ? { ...now, added: new Set() } : now)), 1900)
    return () => clearTimeout(timer)
  }, [added])
  return added
}

const countLabel = (n: number, noun: string) => `${formatInt(n)} ${noun}${n === 1 ? '' : 's'}`

export function FileBrowser({ source, path, onNavigate, leading, status, onShare, onPack, onRecoveryHistory, onTrash, serverActions, ServerMark, FolderNote, className }: FileBrowserProps) {
  const current = normalizePath(path)
  const readEvery = useFollowedVault(source.vaultId, source.key)
  const listing = useQuery<Listing>({
    queryKey: listingKey(source, current),
    queryFn: ({ signal }) => source.list(current, signal),
    staleTime: 10_000,
    refetchInterval: readEvery,
    // Keep the previous folder on screen while the next loads — but only within the same source, and actions are
    // disabled until the new listing arrives so nothing can target the wrong folder.
    placeholderData: (previous, previousQuery) => (previousQuery?.queryKey[1] === source.key ? previous : undefined),
    enabled: source.caps.list || source.mode === 'share',
  })
  const stale = listing.isPlaceholderData

  const view = useUiPrefs(state => state.fileView)
  const setView = useUiPrefs(state => state.setFileView)
  // Somebody asked for it. What the page reads by itself turns no spinner.
  const [asked, setAsked] = useState(0)
  const waiting = listing.isPending || stale || asked > 0
  const [filter, setFilter] = useState('')
  const [finding, setFinding] = useState(false)
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'name', dir: 'asc' })
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [focus, setFocus] = useState(0)
  // Where a range begins, by the entry's key.
  const anchor = useRef<string | null>(null)
  const [preview, setPreview] = useState<Entry | null>(null)
  const [naming, setNaming] = useState<{ mode: 'mkdir' } | { mode: 'rename'; entry: Entry } | null>(null)
  const [destination, setDestination] = useState<{ mode: 'move' | 'copy'; entries: Entry[] } | null>(null)
  const [menuTarget, setMenuTarget] = useState<Entry | null>(null)
  const [dragging, setDragging] = useState(false)
  const dragDepth = useRef(0)
  const fileInput = useRef<HTMLInputElement>(null)
  const folderInput = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)

  // Reset view state when the folder changes.
  useEffect(() => {
    setSelected(new Set())
    setFocus(0)
    setFilter('')
    setFinding(false)
    anchor.current = null
  }, [source.key, current])

  const entries = useMemo(() => {
    const all = listing.data?.entries ?? []
    const q = filter.trim().toLowerCase()
    return sortEntries(q ? all.filter(e => e.name.toLowerCase().includes(q)) : all, sort.key, sort.dir)
  }, [listing.data, filter, sort])

  // The focus stays on its entry when others come and go around it.
  const [placed, setPlaced] = useState({ entries, folder: `${source.key} ${current}` })
  if (placed.entries !== entries) {
    setPlaced({ entries, folder: `${source.key} ${current}` })
    const key = placed.folder === `${source.key} ${current}` ? placed.entries[focus]?.key : undefined
    const now = key === undefined ? -1 : entries.findIndex(e => e.key === key)
    if (now >= 0 && now !== focus) setFocus(now)
    else if (now < 0 && focus >= entries.length) setFocus(Math.max(0, entries.length - 1))
  }

  // A folder that is opened comes from the right, the one above it from the left, once its files are there.
  useLayoutEffect(() => {
    const was = lastShown
    if (stale || !listing.data) return
    lastShown = { source: source.key, path: current, view }
    if (was?.source !== source.key || (was.path === current && was.view === view)) return
    const steps = pathSegments(current).length - pathSegments(was.path).length
    if (listRef.current) arrive(listRef.current, steps ? `${steps > 0 ? 18 : -18}px 0` : '0 8px')
  }, [source.key, current, stale, listing.data, view])
  const added = useAdded(`${source.key} ${current}`, stale ? undefined : listing.data?.entries)

  const selectedEntries = useMemo(() => entries.filter(e => selected.has(e.key)), [entries, selected])

  // ---------- actions ----------

  const refresh = useCallback(
    (...dirs: string[]) => {
      setAsked(n => n + 1)
      return Promise.all([current, ...dirs].map(dir => queryClient.invalidateQueries({ queryKey: listingKey(source, dir) }))).finally(() => setAsked(n => n - 1))
    },
    [source, current],
  )

  const open = useCallback(
    (entry: Entry) => {
      if (entry.kind === 'dir') onNavigate(entry.path)
      else if (source.caps.preview || source.caps.download) setPreview(entry)
    },
    [onNavigate, source.caps.download, source.caps.preview],
  )

  const download = useCallback(
    (entry: Entry) =>
      void startDownload(
        source,
        entry,
        entry.kind === 'dir' ? entry.name || source.rootLabel : entry.name,
        entry.kind === 'dir',
      ),
    [source],
  )

  const upload = useCallback(
    (files: PickedFile[]) => {
      if (!files.length) return
      try {
        startUpload(source, current, files)
      } catch (error) {
        notify.error(error)
      }
    },
    [source, current],
  )

  const remove = useCallback(
    async (targets: Entry[]) => {
      if (!targets.length) return
      const undo = (await source.trashText?.(targets.map(t => t.path))) ?? ''
      const ok = await confirm({
        title: targets.length === 1 ? `Delete “${targets[0].name}”?` : `Delete ${targets.length} items?`,
        description: targets.some(t => t.kind === 'dir') ? `Folders are deleted with everything inside them. ${undo}` : undo,
        confirmLabel: 'Delete',
      })
      if (!ok) return
      let failed = 0
      for (const target of targets) {
        try {
          await source.remove(target.path)
        } catch (error) {
          failed++
          notify.error(error, `Could not delete ${target.name}`)
        }
      }
      setSelected(new Set())
      await refresh()
      if (!failed)
        notify.success(targets.length === 1 ? `Deleted ${targets[0].name}` : `Deleted ${targets.length} items`)
    },
    [refresh, source],
  )

  const transfer = useCallback(
    async (mode: 'move' | 'copy', targets: Entry[], dir: string) => {
      for (const target of targets) {
        const to = joinPath(dir, target.name)
        if (to === target.path) continue
        if (mode === 'move') await source.move(target.path, to)
        else await source.copy(target.path, to)
      }
      setSelected(new Set())
      await refresh(dir)
      notify.success(
        `${mode === 'move' ? 'Moved' : 'Copied'} ${targets.length === 1 ? targets[0].name : `${targets.length} items`}`,
      )
    },
    [refresh, source],
  )

  const entryActions = useCallback(
    (entry: Entry, many: Entry[] = [entry]): MenuEntry[] => {
      const multi = many.length > 1
      const list: MenuEntry[] = []
      if (!multi)
        list.push({
          key: 'open',
          label: entry.kind === 'dir' ? 'Open' : 'Preview',
          icon: entry.kind === 'dir' ? FolderOpenIcon : EyeIcon,
          onSelect: () => open(entry),
          shortcut: '↵',
        })
      if (source.caps.download)
        list.push({
          key: 'download',
          label:
            multi ? `Download ${many.length} items`
            : entry.kind === 'dir' ? 'Download as zip'
            : 'Download',
          icon: DownloadIcon,
          onSelect: () => many.forEach(download),
        })
      if (!multi && source.caps.share && onShare)
        list.push({ key: 'share', label: 'Share link…', icon: ShareNodesIcon, onSelect: () => onShare(entry) })
      if (source.caps.share && onPack) list.push({ key: 'pack', label: onPack.label, icon: GiftIcon, onSelect: () => onPack.start(many) })
      if (!multi && onRecoveryHistory)
        list.push({ key: 'history', label: 'Recovery history…', icon: ClockIcon, onSelect: () => onRecoveryHistory(entry) })
      const server = serverActions?.(many) ?? []
      if (server.length) list.push('separator', ...server)
      if (source.caps.mutate) {
        list.push('separator')
        if (!multi)
          list.push({
            key: 'rename',
            label: 'Rename…',
            icon: PenIcon,
            onSelect: () => setNaming({ mode: 'rename', entry }),
            shortcut: 'F2',
          })
        list.push({
          key: 'move',
          label: 'Move to…',
          icon: ArrowsUpDownLeftRightIcon,
          onSelect: () => setDestination({ mode: 'move', entries: many }),
        })
        list.push({
          key: 'copy',
          label: 'Copy to…',
          icon: CopyIcon,
          onSelect: () => setDestination({ mode: 'copy', entries: many }),
        })
        list.push('separator')
        list.push({
          key: 'delete',
          label: multi ? `Delete ${many.length} items` : 'Delete',
          icon: TrashIcon,
          danger: true,
          onSelect: () => void remove(many),
          shortcut: 'Del',
        })
      }
      return list
    },
    [download, onPack, onRecoveryHistory, onShare, open, remove, serverActions, source.caps.download, source.caps.mutate, source.caps.share],
  )

  // ---------- selection & keyboard ----------

  const selectIndex = (index: number, event?: { shiftKey?: boolean; metaKey?: boolean; ctrlKey?: boolean }) => {
    const entry = entries[index]
    if (!entry) return
    setFocus(index)
    const from = event?.shiftKey ? entries.findIndex(e => e.key === anchor.current) : -1
    if (from >= 0) {
      const [a, b] = [Math.min(from, index), Math.max(from, index)]
      setSelected(new Set(entries.slice(a, b + 1).map(e => e.key)))
    } else if (event?.metaKey || event?.ctrlKey) {
      setSelected(prev => {
        const next = new Set(prev)
        if (next.has(entry.key)) next.delete(entry.key)
        else next.add(entry.key)
        return next
      })
      anchor.current = entry.key
    } else {
      setSelected(new Set([entry.key]))
      anchor.current = entry.key
    }
  }

  const toggle = (entry: Entry, index: number) => {
    setFocus(index)
    anchor.current = entry.key
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(entry.key)) next.delete(entry.key)
      else next.add(entry.key)
      return next
    })
  }

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (stale || !entries.length) return
    const cols = view === 'grid' ? gridCols : 1
    const move = (delta: number) => {
      event.preventDefault()
      const index = Math.max(0, Math.min(entries.length - 1, focus + delta))
      selectIndex(index, { shiftKey: event.shiftKey })
      virtualizer.scrollToIndex(view === 'grid' ? Math.floor(index / cols) : index, { align: 'auto' })
    }
    const target = entries[focus]
    switch (event.key) {
      case 'ArrowDown':
        return move(cols)
      case 'ArrowUp':
        return move(-cols)
      case 'ArrowRight':
        return view === 'grid' ? move(1) : undefined
      case 'ArrowLeft':
        return view === 'grid' ? move(-1) : undefined
      case 'Home':
        return move(-entries.length)
      case 'End':
        return move(entries.length)
      case 'Enter':
        if (target) {
          event.preventDefault()
          open(target)
        }
        return
      case 'Backspace':
        // ⌘⌫ deletes, like Finder; plain Backspace goes up a folder.
        if (event.metaKey) {
          if (source.caps.mutate && selectedEntries.length) {
            event.preventDefault()
            void remove(selectedEntries)
          }
          return
        }
        if (current !== '/') {
          event.preventDefault()
          onNavigate(parentOf(current))
        }
        return
      case 'Delete':
        if (source.caps.mutate && selectedEntries.length) {
          event.preventDefault()
          void remove(selectedEntries)
        }
        return
      case 'F2':
        if (source.caps.mutate && target) {
          event.preventDefault()
          setNaming({ mode: 'rename', entry: target })
        }
        return
      case 'Escape':
        setSelected(new Set())
        return
      case 'a':
        if (event.metaKey || event.ctrlKey) {
          event.preventDefault()
          setSelected(new Set(entries.map(e => e.key)))
        }
        return
    }
  }

  // ---------- drag & drop ----------

  const canUpload = source.caps.upload && !stale
  const dropProps =
    canUpload ?
      {
        onDragEnter: (event: React.DragEvent) => {
          if (!event.dataTransfer.types.includes('Files')) return
          event.preventDefault()
          dragDepth.current++
          setDragging(true)
        },
        onDragLeave: (event: React.DragEvent) => {
          if (!event.dataTransfer.types.includes('Files')) return
          dragDepth.current = Math.max(0, dragDepth.current - 1)
          if (!dragDepth.current) setDragging(false)
        },
        onDragOver: (event: React.DragEvent) => {
          if (!event.dataTransfer.types.includes('Files')) return
          event.preventDefault()
          event.dataTransfer.dropEffect = 'copy'
        },
        onDrop: (event: React.DragEvent) => {
          if (!event.dataTransfer.types.includes('Files')) return
          event.preventDefault()
          dragDepth.current = 0
          setDragging(false)
          void collectDropped(event.dataTransfer).then(upload, error =>
            notify.error(error, 'Could not read the dropped files'),
          )
        },
      }
    : {}

  // ---------- virtualization ----------

  const [gridCols, setGridCols] = useState(4)
  const [tileWidth, setTileWidth] = useState(176)
  const [scrollMargin, setScrollMargin] = useState(0)
  useLayoutEffect(() => {
    const el = listRef.current
    if (!el) return
    const measure = () => {
      setScrollMargin(el.getBoundingClientRect().top + window.scrollY)
      const cols = Math.max(2, Math.floor(el.clientWidth / 176))
      setGridCols(cols)
      setTileWidth(el.clientWidth / cols)
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [listing.isPending])

  const rowCount = view === 'grid' ? Math.ceil(entries.length / gridCols) : entries.length
  const virtualizer = useWindowVirtualizer({
    count: rowCount,
    estimateSize: () => (view === 'grid' ? TILE_ROW_HEIGHT : ROW_HEIGHT),
    overscan: view === 'grid' ? 3 : 12,
    scrollMargin,
  })
  // What comes or goes above the screen takes nothing on it along: somebody who reads further down stays at their files.
  const order = [source.key, current, view, gridCols, sort.key, sort.dir, filter].join('\n')
  const held = useRef<{ order: string; entries: Entry[] } | null>(null)
  useLayoutEffect(() => {
    const was = held.current
    held.current = stale ? null : { order, entries }
    if (!was || stale || was.order !== order || was.entries === entries) return
    const [perRow, height] = view === 'grid' ? [gridCols, TILE_ROW_HEIGHT] : [1, ROW_HEIGHT]
    const top = Math.ceil((window.scrollY - scrollMargin) / height) * perRow
    if (top <= 0) return
    const now = new Map(entries.map((e, i) => [e.key, i]))
    const at = was.entries.findIndex((e, i) => i >= top && now.has(e.key))
    const rows = at < 0 ? 0 : Math.floor(now.get(was.entries[at].key)! / perRow) - Math.floor(at / perRow)
    if (rows) window.scrollBy({ top: rows * height, behavior: 'instant' })
  }, [order, entries, stale, view, gridCols, scrollMargin])
  const items = virtualizer.getVirtualItems()
  const firstRow = items[0]?.index ?? 0
  const lastRow = items.length ? items[items.length - 1].index : -1
  const visibleEntries =
    view === 'grid' ?
      entries.slice(firstRow * gridCols, (lastRow + 1) * gridCols)
    : entries.slice(firstRow, lastRow + 1)
  const thumb = useThumbnails(source, visibleEntries, true, thumbnailSizeFor(view, tileWidth))

  const contextEntries =
    menuTarget ?
      selected.has(menuTarget.key) && selectedEntries.length > 1 ?
        entryActions(menuTarget, selectedEntries)
      : entryActions(menuTarget)
    : []

  // ---------- render ----------

  const segments = pathSegments(current)
  const serverMenu = serverActions?.(selectedEntries) ?? []
  // Of what is here: a selected file can be gone since, or be filtered out.
  const allSelected = entries.length > 0 && selectedEntries.length === entries.length
  const filterBox = (className: string, width: string, autoFocus = false) => (
    <div className={cn('relative', className)}>
      <MagnifyingGlassIcon className="text-fg-faint pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" aria-hidden />
      <Input
        value={filter}
        onChange={e => setFilter(e.target.value)}
        placeholder="Filter this folder"
        aria-label="Filter this folder"
        autoFocus={autoFocus}
        className={cn('h-8 pl-8', width)}
      />
    </div>
  )

  return (
    <div className={cn('relative', className)} {...dropProps}>
      {/* toolbar (the selection bar overlays it, so selecting never shifts the list under the pointer) */}
      <div className="relative mb-4">
        <div className="flex flex-wrap items-center gap-2">
          {leading}
          {/* Below a desktop's width a long path takes a line of its own, and a long name as many as it needs. */}
          <nav aria-label="Folder path" className="flex min-w-0 flex-1 items-center gap-0.5 text-sm max-lg:flex-auto max-lg:flex-wrap">
            <button
              type="button"
              onClick={() => onNavigate('/')}
              className={cn(
                'text-fg-muted hover:bg-surface-2 hover:text-fg inline-flex max-w-[16rem] items-center gap-1.5 rounded-md px-2 py-1',
                !segments.length && 'text-fg font-medium',
              )}>
              <HouseIcon className="size-3.5 shrink-0" aria-hidden />
              <span className={cn('truncate', leading && 'sr-only')}>{source.rootLabel}</span>
            </button>
            {segments.map((segment, index) => {
              const last = index === segments.length - 1
              return (
                <React.Fragment key={index}>
                  <ChevronRightIcon className="text-fg-faint size-3 shrink-0" aria-hidden />
                  <button
                    type="button"
                    aria-current={last ? 'page' : undefined}
                    title={segment}
                    onClick={() => onNavigate(`/${segments.slice(0, index + 1).join('/')}`)}
                    className={cn(
                      'text-fg-muted hover:bg-surface-2 hover:text-fg max-w-[14rem] truncate rounded-md px-2 py-1 max-lg:max-w-full max-lg:text-left max-lg:break-words max-lg:whitespace-normal',
                      // Beside the one before it while there is room for some words in a row.
                      last && 'text-fg font-medium max-lg:min-w-0 max-lg:flex-[1_1_60%]',
                    )}>
                    {segment}
                  </button>
                </React.Fragment>
              )
            })}
            {waiting ?
              <Spinner className="ml-2 size-3.5" />
            : null}
          </nav>
          {status}
          <div className="ml-auto flex items-center gap-1.5">
            {filterBox('hidden sm:block', 'w-40')}
            {/* On a phone the filter takes a row of its own once asked for. */}
            <IconButton
              label={finding ? 'Close the filter' : 'Filter'}
              icon={finding ? XmarkIcon : FilterIcon}
              size="icon-sm"
              className={cn('sm:hidden', finding && 'text-accent-text')}
              aria-expanded={finding}
              onClick={() => {
                setFinding(!finding)
                setFilter('')
              }}
            />
            <IconButton label="Refresh" icon={ArrowsRotateIcon} size="icon-sm" onClick={() => void refresh()} />
            {onTrash ?
              <IconButton label="Trash" icon={TrashIcon} size="icon-sm" onClick={onTrash} />
            : null}
            <IconButton
              label={view === 'list' ? 'Grid view' : 'List view'}
              icon={view === 'list' ? Grid2Icon : ListIcon}
              size="icon-sm"
              onClick={() => setView(view === 'list' ? 'grid' : 'list')}
            />
            {source.caps.mutate ?
              <IconButton
                label="New folder"
                icon={FolderPlusIcon}
                size="icon-sm"
                disabled={stale}
                onClick={() => setNaming({ mode: 'mkdir' })}
              />
            : null}
            {source.caps.upload ?
              <DropdownMenu
                label="Upload"
                trigger={
                  <Button variant="primary" size="sm" disabled={stale}>
                    <UploadIcon aria-hidden /> Upload
                  </Button>
                }
                entries={[
                  { key: 'files', label: 'Files…', icon: FileArrowUpIcon, onSelect: () => fileInput.current?.click() },
                  ...(source.caps.folders ?
                    [
                      {
                        key: 'folder',
                        label: 'Folder…',
                        icon: FolderOpenIcon,
                        onSelect: () => folderInput.current?.click(),
                      },
                    ]
                  : []),
                ]}
              />
            : null}
          </div>
          {finding ? filterBox('order-last w-full animate-pop-in sm:hidden', 'w-full', true) : null}
          <input
            ref={fileInput}
            type="file"
            multiple
            hidden
            onChange={event => {
              upload(collectPicked(event.target.files))
              event.target.value = ''
            }}
          />
          <input
            ref={folderInput}
            type="file"
            hidden
            {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
            onChange={event => {
              upload(collectPicked(event.target.files))
              event.target.value = ''
            }}
          />
        </div>
        {/* selection bar */}
        {selectedEntries.length > 0 ?
          <div className="animate-pop-in data-leaving:animate-fade-out rounded-card border-accent-line bg-bg-raised absolute inset-x-0 top-0 z-20 flex min-h-full flex-wrap items-center gap-1 border px-3 text-sm shadow-[var(--shadow-pop)] max-lg:py-1.5 lg:gap-2">
            <span className="text-fg tabular mr-1 font-medium whitespace-nowrap">
              <RollingText text={formatInt(selectedEntries.length)} /> selected
            </span>
            {/* On a phone: how many and the way out on the first line, what to do with them on the second. */}
            <div className="flex flex-wrap items-center gap-1 max-lg:order-last max-lg:w-full max-lg:justify-between lg:gap-2">
            {source.caps.download ?
              <Button size="sm" variant="ghost" onClick={() => selectedEntries.forEach(download)}>
                <DownloadIcon aria-hidden /> <span className="max-lg:sr-only">Download</span>
              </Button>
            : null}
            {source.caps.share && onPack ?
              <Button size="sm" variant="ghost" onClick={() => onPack.start(selectedEntries)}>
                <GiftIcon aria-hidden /> <span className="max-lg:sr-only">{onPack.label}</span>
              </Button>
            : null}
            {serverMenu.length ?
              <DropdownMenu
                label={selectedEntries[0].store ? 'Where this is stored' : 'Space on this server'}
                entries={serverMenu}
                trigger={
                  <Button size="sm" variant="ghost">
                    <HardDriveIcon aria-hidden /> <span className="max-lg:sr-only">{selectedEntries[0].store ? 'Store' : 'On server'}</span>
                  </Button>
                }
              />
            : null}
            {source.caps.mutate ?
              <>
                {selectedEntries.length === 1 ?
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setNaming({ mode: 'rename', entry: selectedEntries[0] })}>
                    <PenIcon aria-hidden /> <span className="max-lg:sr-only">Rename</span>
                  </Button>
                : null}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setDestination({ mode: 'move', entries: selectedEntries })}>
                  <ArrowsUpDownLeftRightIcon aria-hidden /> <span className="max-lg:sr-only">Move</span>
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setDestination({ mode: 'copy', entries: selectedEntries })}>
                  <CopyIcon aria-hidden /> <span className="max-lg:sr-only">Copy</span>
                </Button>
                <Button size="sm" variant="danger" onClick={() => void remove(selectedEntries)}>
                  <TrashIcon aria-hidden /> <span className="max-lg:sr-only">Delete</span>
                </Button>
              </>
            : null}
            </div>
            <div className="ml-auto">
              <IconButton label="Clear selection" icon={XmarkIcon} size="icon-sm" onClick={() => setSelected(new Set())} />
            </div>
            <Leaves here />
          </div>
        : null}
      </div>

      {/* body */}
      <div className="panel relative overflow-hidden">
        {FolderNote && listing.data?.dir && !stale ? <FolderNote folder={listing.data.dir} /> : null}
        {view === 'list' ?
          <div className="border-line text-fg-subtle grid grid-cols-[2rem_minmax(0,1fr)_6rem_10rem_2.5rem] items-center gap-3 border-b px-3 py-2 text-xs max-lg:grid-cols-[2rem_minmax(0,1fr)_2.5rem]">
            <Checkbox
              aria-label="Select all"
              checked={
                allSelected ? true
                : selectedEntries.length ?
                  'indeterminate'
                : false
              }
              onCheckedChange={() => setSelected(allSelected ? new Set() : new Set(entries.map(e => e.key)))}
              disabled={!entries.length || stale}
            />
            {(['name', 'size', 'modified'] as SortKey[]).map(key => (
              <button
                key={key}
                type="button"
                onClick={() => setSort(s => ({ key, dir: s.key === key && s.dir === 'asc' ? 'desc' : 'asc' }))}
                aria-sort={
                  sort.key === key ?
                    sort.dir === 'asc' ?
                      'ascending'
                    : 'descending'
                  : undefined
                }
                className={cn(
                  'hover:text-fg flex items-center gap-1 text-left font-medium capitalize',
                  key !== 'name' && 'max-lg:hidden',
                  key === 'size' && 'flex-row-reverse',
                  key === 'modified' && 'pl-3',
                )}>
                {key}
                <span aria-hidden className={cn('text-[9px] transition-[opacity,rotate] duration-base', sort.key !== key && 'opacity-0', sort.key === key && sort.dir === 'desc' && 'rotate-180')}>
                  ▲
                </span>
              </button>
            ))}
            <span />
          </div>
        : null}

        <ContextMenu entries={contextEntries} onOpenChange={o => !o && setMenuTarget(null)}>
          <div
            ref={listRef}
            role="listbox"
            aria-label={`Contents of ${current === '/' ? source.rootLabel : baseName(current)}`}
            aria-multiselectable="true"
            aria-busy={waiting || undefined}
            aria-activedescendant={entries[focus] ? `fs-row-${focus}` : undefined}
            tabIndex={0}
            onKeyDown={onKeyDown}
            className={cn(
              'relative min-h-64 outline-none focus-visible:shadow-[inset_0_0_0_1px_var(--accent-line)]',
              stale && 'pointer-events-none opacity-60 transition-opacity',
            )}
            style={{ height: entries.length ? virtualizer.getTotalSize() + (view === 'grid' ? 12 : 0) : undefined }}>
            {listing.isPending ?
              <div className="space-y-2 p-4">
                {Array.from({ length: 6 }, (_, i) => (
                  <div key={i} className="skeleton h-9" style={{ opacity: 1 - i * 0.14 }} />
                ))}
              </div>
            : listing.error && !listing.data ?
              <ErrorState error={listing.error} onRetry={() => void listing.refetch()} />
            : !entries.length ?
              filter ?
                <EmptyState icon={MagnifyingGlassIcon} title={`Nothing matches “${filter}”`} action={<Button onClick={() => setFilter('')}>Clear the filter</Button>} />
              : <EmptyState
                  icon={FolderOpenIcon}
                  title={source.caps.list ? 'This folder is empty' : 'Nothing to show'}
                  description={source.caps.upload ? 'Drop files anywhere on this page, or use Upload.' : undefined}
                  action={
                    source.caps.upload ?
                      <Button variant="secondary" onClick={() => fileInput.current?.click()}>
                        <UploadIcon aria-hidden /> Upload files
                      </Button>
                    : undefined
                  }
                />

            : items.map(row => {
                if (view === 'grid') {
                  const start = row.index * gridCols
                  return (
                    <div
                      key={row.key}
                      className="absolute inset-x-0 grid gap-3 px-3 pt-3"
                      style={{
                        transform: `translateY(${row.start - virtualizer.options.scrollMargin}px)`,
                        gridTemplateColumns: `repeat(${gridCols}, minmax(0, 1fr))`,
                      }}>
                      {entries.slice(start, start + gridCols).map((entry, offset) => (
                        <GridTile
                          key={entry.key}
                          ServerMark={ServerMark}
                          id={`fs-row-${start + offset}`}
                          entry={entry}
                          thumb={thumb(entry)}
                          selected={selected.has(entry.key)}
                          added={added.has(entry.key)}
                          focused={focus === start + offset}
                          onClick={event => selectIndex(start + offset, event)}
                          onOpen={() => open(entry)}
                          onContext={() => {
                            setMenuTarget(entry)
                            if (!selected.has(entry.key)) selectIndex(start + offset)
                          }}
                          menu={<RowMenu entries={entryActions(entry)} />}
                        />
                      ))}
                    </div>
                  )
                }
                const entry = entries[row.index]
                return (
                  <Row
                    key={entry.key}
                    id={`fs-row-${row.index}`}
                    ServerMark={ServerMark}
                    entry={entry}
                    thumb={thumb(entry)}
                    selected={selected.has(entry.key)}
                    added={added.has(entry.key)}
                    focused={focus === row.index}
                    top={row.start - virtualizer.options.scrollMargin}
                    onClick={event => selectIndex(row.index, event)}
                    onToggle={() => toggle(entry, row.index)}
                    onOpen={() => open(entry)}
                    onContext={() => {
                      setMenuTarget(entry)
                      if (!selected.has(entry.key)) selectIndex(row.index)
                    }}
                    menu={<RowMenu entries={entryActions(entry)} />}
                  />
                )
              })
            }
          </div>
        </ContextMenu>

        {entries.length ?
          <div className="border-line text-fg-subtle tabular flex items-center justify-between border-t px-4 py-2 text-xs">
            <span>
              {countLabel(entries.filter(e => e.kind === 'dir').length, 'folder')} ·{' '}
              {countLabel(entries.filter(e => e.kind === 'file').length, 'file')}
            </span>
            <RollingText text={formatBytes(entries.reduce((sum, e) => sum + (e.kind === 'file' ? (e.size ?? 0) : 0), 0))} />
          </div>
        : null}
      </div>

      {dragging ?
        <div className="animate-fade-in bg-bg/70 pointer-events-none fixed inset-0 z-50 grid place-items-center backdrop-blur-sm">
          <div className="glass-strong rounded-panel border-accent-line flex flex-col items-center gap-3 border-2 border-dashed px-14 py-10 text-center">
            <UploadIcon className="text-accent-text size-8" aria-hidden />
            <p className="text-fg text-base font-medium">Drop to upload</p>
            <p className="text-fg-subtle text-sm">into {current === '/' ? source.rootLabel : baseName(current)}</p>
          </div>
        </div>
      : null}

      {preview ?
        <PreviewSheet
          source={source}
          entry={preview}
          siblings={entries}
          onOpenChange={o => !o && setPreview(null)}
          onSelect={setPreview}
          onDownload={download}
          onShare={onShare}
          onRecoveryHistory={onRecoveryHistory}
        />
      : null}

      {naming ?
        <NameDialog
          open={naming !== null}
          onOpenChange={o => !o && setNaming(null)}
          title={naming?.mode === 'rename' ? `Rename ${naming.entry.kind === 'dir' ? 'folder' : 'file'}` : 'New folder'}
          initial={naming?.mode === 'rename' ? naming.entry.name : ''}
          confirmLabel={naming?.mode === 'rename' ? 'Rename' : 'Create'}
          onSubmit={async name => {
            if (naming?.mode === 'rename') {
              if (name === naming.entry.name) return
              await source.rename(naming.entry.path, joinPath(parentOf(naming.entry.path), name))
              notify.success(`Renamed to ${name}`)
            } else {
              await source.mkdir(joinPath(current, name))
            }
            await refresh()
          }}
        />
      : null}

      {destination ?
        <DestinationDialog
          open
          onOpenChange={o => !o && setDestination(null)}
          source={source}
          title={`${destination.mode === 'move' ? 'Move' : 'Copy'} ${destination.entries.length === 1 ? `“${destination.entries[0].name}”` : `${destination.entries.length} items`}`}
          confirmLabel={destination.mode === 'move' ? 'Move' : 'Copy'}
          startPath={current}
          disabledPaths={destination.entries.filter(e => e.kind === 'dir').map(e => e.path)}
          onSubmit={dir => transfer(destination.mode, destination.entries, dir)}
        />
      : null}
    </div>
  )
}

const RowMenu = ({ entries }: { entries: MenuEntry[] }) => (
  <DropdownMenu
    label="Item actions"
    entries={entries}
    trigger={
      <button
        type="button"
        tabIndex={-1}
        aria-label="Item actions"
        className="text-fg-subtle hover:bg-surface-3 hover:text-fg grid size-8 place-items-center rounded-md opacity-100 transition data-[state=open]:opacity-100 pointer-fine:opacity-0 pointer-fine:group-hover:opacity-100 pointer-fine:group-aria-selected:opacity-100">
        <EllipsisIcon className="size-4" aria-hidden />
      </button>
    }
  />
)

interface ItemProps {
  id: string
  ServerMark?: Mark
  entry: Entry
  thumb: string | null
  selected: boolean
  added: boolean
  focused: boolean
  onClick: (event: React.MouseEvent) => void
  onOpen: () => void
  onContext: () => void
  menu: React.ReactNode
}

const Thumb = ({ entry, thumb, large }: { entry: Entry; thumb: string | null; large?: boolean }) => {
  // A picture that can't be fetched falls back to the file's own icon, not to the browser's broken-picture box.
  const [failed, setFailed] = useState<string | null>(null)
  return thumb && failed !== thumb ?
    // eslint-disable-next-line @next/next/no-img-element -- authenticated thumbnail route
    <img
      src={thumb}
      alt=""
      loading="lazy"
      decoding="async"
      onError={() => setFailed(thumb)}
      className={cn('shrink-0 rounded object-cover', large ? 'h-28 w-full' : 'size-8')}
    />
  : <span className={cn('bg-surface-2 grid shrink-0 place-items-center rounded', large ? 'h-28 w-full' : 'size-8')}>
      <FileIcon entry={entry} className={large ? 'size-9' : undefined} />
    </span>
}

const Row = React.memo(function Row({
  id,
  ServerMark,
  entry,
  thumb,
  selected,
  added,
  focused,
  top,
  onClick,
  onToggle,
  onOpen,
  onContext,
  menu,
}: ItemProps & { top: number; onToggle: () => void }) {
  return (
    <div
      id={id}
      role="option"
      aria-selected={selected}
      onClick={onClick}
      onDoubleClick={onOpen}
      onContextMenu={onContext}
      className={cn(
        'group border-line/50 hover:bg-surface-2 absolute inset-x-0 grid cursor-default select-none grid-cols-[2rem_minmax(0,1fr)_6rem_10rem_2.5rem] items-center gap-3 border-b px-3 text-sm transition-[background-color,box-shadow,transform] max-lg:grid-cols-[2rem_minmax(0,1fr)_2.5rem]',
        selected && 'bg-accent-soft hover:bg-accent-soft',
        added && 'animate-arrived',
        focused && 'shadow-[inset_2px_0_0_var(--accent)]',
      )}
      style={{ height: ROW_HEIGHT, transform: `translateY(${top}px)` }}>
      <Checkbox
        tabIndex={-1}
        aria-label={`Select ${entry.name}`}
        checked={selected}
        onClick={event => event.stopPropagation()}
        onCheckedChange={onToggle}
        className={cn(
          'pointer-fine:opacity-0 pointer-fine:group-hover:opacity-100',
          selected && 'pointer-fine:opacity-100',
        )}
      />
      <div className="flex min-w-0 items-center gap-3">
        <Thumb entry={entry} thumb={thumb} />
        <div className="min-w-0">
          <div className="flex min-w-0 items-center">
            <button
              type="button"
              tabIndex={-1}
              onClick={event => {
                // The name works like a link; the row's own double-click handles the second click of a double-click.
                if (event.detail > 1) return
                event.stopPropagation()
                onOpen()
              }}
              className="text-fg hover:text-accent-text min-w-0 truncate text-left">
              {entry.name}
            </button>
            {ServerMark ? <ServerMark entry={entry} /> : null}
          </div>
          <div className="text-fg-subtle truncate text-xs lg:hidden">
            {entry.kind === 'dir' ? 'Folder' : entry.missing ? 'Contents missing' : formatBytes(entry.size)}
            {entry.modified ? ` · ${formatRelative(entry.modified)}` : ''}
          </div>
        </div>
      </div>
      <span className="text-fg-subtle tabular text-right max-lg:hidden">
        {entry.kind === 'dir' ?
          entry.fileCount !== undefined ?
            countLabel(entry.fileCount + (entry.dirCount ?? 0), 'item')
          : '—'
        : entry.missing ? 'Contents missing'
        : formatBytes(entry.size)}
      </span>
      <span
        className="text-fg-subtle truncate pl-3 max-lg:hidden"
        title={entry.modified ? formatDateTime(entry.modified) : undefined}>
        {entry.modified ? formatRelative(entry.modified) : '—'}
      </span>
      <div onClick={event => event.stopPropagation()}>{menu}</div>
    </div>
  )
})

const GridTile = React.memo(function GridTile({
  id,
  ServerMark,
  entry,
  thumb,
  selected,
  added,
  focused,
  onClick,
  onOpen,
  onContext,
  menu,
}: ItemProps) {
  return (
    <div
      id={id}
      role="option"
      aria-selected={selected}
      onClick={onClick}
      onDoubleClick={onOpen}
      onContextMenu={onContext}
      className={cn(
        'group rounded-card border-line bg-surface-1 hover:border-line-strong hover:bg-surface-2 relative flex h-[184px] cursor-default select-none flex-col gap-2 border p-2 transition-colors',
        added && 'animate-arrived',
        selected && 'border-accent-line bg-accent-soft hover:border-accent-line hover:bg-accent-soft',
        focused && 'shadow-[0_0_0_1px_var(--accent)]',
      )}>
      <Thumb entry={entry} thumb={thumb} large />
      <div className="flex min-w-0 items-start gap-1">
        <div className="min-w-0 flex-1">
          <button
            type="button"
            tabIndex={-1}
            onClick={event => {
              if (event.detail > 1) return
              event.stopPropagation()
              onOpen()
            }}
            className="text-fg hover:text-accent-text inline-block max-w-full truncate text-left text-sm">
            {entry.name}
          </button>
          <div className="text-fg-subtle tabular truncate text-xs">
            {entry.kind === 'dir' ? 'Folder' : entry.missing ? 'Contents missing' : formatBytes(entry.size)}
            {ServerMark ? <ServerMark entry={entry} /> : null}
          </div>
        </div>
        <div onClick={event => event.stopPropagation()}>{menu}</div>
      </div>
    </div>
  )
})
