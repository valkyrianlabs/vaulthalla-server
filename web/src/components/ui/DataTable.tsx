'use client'

import React, { useId, useMemo, useState, useSyncExternalStore } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { cn } from '@/util/cn'
import { Input } from '@/components/ui/Field'
import { ChevronDownIcon } from '@/components/ui/icons'
import { useRowMotion } from '@/components/ui/rowMotion'
import { useFold } from '@/components/ui/useFold'

export interface Column<T> {
  key: string
  header: React.ReactNode
  cell: (row: T) => React.ReactNode
  // Enables header sorting on this column.
  sortValue?: (row: T) => string | number | null | undefined
  className?: string
  headerClassName?: string
  // Hide below this breakpoint.
  hideBelow?: 'sm' | 'md' | 'lg' | 'xl'
}

const hide = { sm: 'hidden sm:table-cell', md: 'hidden md:table-cell', lg: 'hidden lg:table-cell', xl: 'hidden xl:table-cell' }

const FROM = { sm: 640, md: 768, lg: 1024, xl: 1280 }
const RANK = ['xl', 'lg', 'md', 'sm'] as const

// The breakpoints the window is below, e.g. "lg xl".
const below = () => RANK.filter(name => window.innerWidth < FROM[name]).join(' ')
const onResize = (changed: () => void) => {
  window.addEventListener('resize', changed)
  return () => window.removeEventListener('resize', changed)
}

// Columns make room for each other, so the last cell has its own place. Only where not even the first ones fit does the
// table scroll: then it stays at the edge, and the text runs out under a wide soft edge before it.
const pinned =
  'sticky right-0 bg-surface-solid before:pointer-events-none before:absolute before:inset-y-0 before:-left-8 before:w-8 before:bg-linear-to-l before:from-surface-solid before:to-transparent'

// A compact, sortable, filterable list. Big lists (thousands of rows) belong in a virtualized view instead.
//
// It never scrolls sideways while that can be helped: columns that don't fit leave the row, those with the widest
// `hideBelow` first, then from the right; the first one stays. What a row leaves out is behind its arrow, unless the row
// itself opens something. `detail` takes the place of that list: it is everything about the row.
export function DataTable<T>({
  rows,
  columns,
  rowKey,
  onRowClick,
  rowHref,
  empty,
  filter,
  filterPlaceholder = 'Filter…',
  toolbar,
  className,
  initialSort,
  rowActions,
  detail,
  rowLabel,
}: {
  rows: T[]
  columns: Column<T>[]
  rowKey: (row: T) => string | number
  onRowClick?: (row: T) => void
  rowHref?: (row: T) => string | undefined
  empty?: React.ReactNode
  filter?: (row: T, query: string) => boolean
  filterPlaceholder?: string
  toolbar?: React.ReactNode
  className?: string
  initialSort?: { key: string; dir: 'asc' | 'desc' }
  rowActions?: (row: T) => React.ReactNode
  detail?: (row: T) => React.ReactNode
  // What the arrow of a row calls it: "Show more about <label>".
  rowLabel?: (row: T) => string
}) {
  const router = useRouter()
  const keys = useMemo(() => rows.map(row => String(rowKey(row))), [rows, rowKey])
  const body = useRowMotion(keys)
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState(initialSort)

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    const filtered = q && filter ? rows.filter(row => filter(row, q)) : rows
    const column = sort ? columns.find(c => c.key === sort.key) : undefined
    if (!column?.sortValue || !sort) return filtered
    const dir = sort.dir === 'asc' ? 1 : -1
    return [...filtered].sort((a, b) => {
      const av = column.sortValue!(a)
      const bv = column.sortValue!(b)
      if (av === bv) return 0
      if (av === null || av === undefined) return 1
      if (bv === null || bv === undefined) return -1
      return (typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av).localeCompare(String(bv))) * dir
    })
  }, [rows, query, filter, sort, columns])

  // In the order they go.
  const order = useMemo(() => {
    const rank = (c: Column<T>) => (c.hideBelow ? RANK.indexOf(c.hideBelow) : RANK.length)
    return columns
      .map((c, i) => ({ key: c.key, rank: rank(c), i }))
      .slice(1)
      .sort((a, b) => a.rank - b.rank || b.i - a.i)
      .map(c => c.key)
  }, [columns])
  const { frame, folded, over } = useFold(order.length)
  const gone = new Set(order.slice(0, folded))
  const narrow = useSyncExternalStore(onResize, below, () => '').split(' ')
  const left = columns.filter(c => gone.has(c.key) || (c.hideBelow && narrow.includes(c.hideBelow)))
  const expands = Boolean(detail) || (left.length > 0 && !onRowClick && !rowHref)
  const [open, setOpen] = useState<ReadonlySet<string | number>>(new Set())
  const toggle = (key: string | number) =>
    setOpen(now => {
      const next = new Set(now)
      if (!next.delete(key)) next.add(key)
      return next
    })
  const id = useId()
  const last = Boolean(rowActions) || expands
  const columnClass = (c: Column<T>) => (gone.has(c.key) ? 'hidden' : c.hideBelow && hide[c.hideBelow])

  const toggleSort = (key: string) =>
    setSort(current => (current?.key === key ? { key, dir: current.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'asc' }))

  return (
    <div className={cn('panel overflow-hidden', className)}>
      {filter || toolbar ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2.5">
          {filter ? (
            <Input
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder={filterPlaceholder}
              aria-label={filterPlaceholder}
              className="h-8 max-w-xs bg-transparent max-sm:max-w-none"
            />
          ) : null}
          <div className="ml-auto flex flex-wrap items-center gap-2">{toolbar}</div>
        </div>
      ) : null}
      <div ref={frame} className={cn('relative', over ? 'overflow-x-auto' : 'overflow-x-clip', over && !last && 'scroll-edges-x')}>
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-line text-left text-xs text-fg-subtle">
              {columns.map(column => (
                <th
                  key={column.key}
                  scope="col"
                  aria-sort={sort?.key === column.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                  className={cn('h-9 px-4 font-medium whitespace-nowrap', column.headerClassName, columnClass(column))}>
                  {column.sortValue ? (
                    <button type="button" onClick={() => toggleSort(column.key)} className="inline-flex items-center gap-1 hover:text-fg">
                      {column.header}
                      <span aria-hidden className={cn('text-[10px] opacity-0 transition-[opacity,rotate] duration-base', sort?.key === column.key && 'opacity-100', sort?.key === column.key && sort.dir === 'desc' && 'rotate-180')}>
                        ▲
                      </span>
                    </button>
                  ) : (
                    column.header
                  )}
                </th>
              ))}
              {last ? <th className={cn('w-12', over && pinned)} aria-label="Actions" /> : null}
            </tr>
          </thead>
          <tbody ref={body}>
            {visible.map(row => {
              const href = rowHref?.(row)
              const key = rowKey(row)
              const shown = expands && open.has(key)
              const toggles = expands && !onRowClick && !href
              const clickable = Boolean(onRowClick || href || toggles)
              return (
                <React.Fragment key={key}>
                  <tr
                    data-row={key}
                    onClick={
                      clickable
                        ? event => {
                            if ((event.target as HTMLElement).closest('button,a,input,label,[role="menuitem"]')) return
                            // Text that was marked to be copied isn't a press.
                            if (toggles && window.getSelection()?.toString()) return
                            if (onRowClick) onRowClick(row)
                            else if (href) router.push(href)
                            else toggle(key)
                          }
                        : undefined
                    }
                    className={cn(
                      'group border-b border-line/60 last:border-0 transition-colors hover:bg-surface-2',
                      clickable && 'cursor-pointer',
                      shown && 'border-transparent bg-surface-1',
                    )}>
                    {columns.map((column, index) => (
                      <td key={column.key} className={cn('h-11 px-4 py-1.5 align-middle', index === 0 && typeof column.header === 'string' && 'max-sm:w-full max-sm:max-w-36', column.className, columnClass(column))}>
                        {index === 0 && href ? (
                          <Link href={href} className="font-medium text-fg hover:text-accent-text focus-visible:text-accent-text">
                            {column.cell(row)}
                          </Link>
                        ) : (
                          column.cell(row)
                        )}
                      </td>
                    ))}
                    {last ? (
                      <td className={cn('w-12 pr-2 pl-1 text-right', over && ['group-hover:bg-[image:linear-gradient(var(--surface-2),var(--surface-2))]', pinned])}>
                        <span className="inline-flex items-center gap-0.5">
                          {rowActions?.(row)}
                          {expands ? (
                            <button
                              type="button"
                              aria-expanded={shown}
                              aria-controls={`${id}-${key}`}
                              aria-label={[shown ? 'Show less' : 'Show more', rowLabel ? `about ${rowLabel(row)}` : ''].filter(Boolean).join(' ')}
                              onClick={() => toggle(key)}
                              className="grid size-8 shrink-0 place-items-center rounded-md text-fg-subtle transition-colors hover:bg-surface-3 hover:text-fg">
                              <ChevronDownIcon aria-hidden className={cn('size-3.5 transition-transform duration-base', shown && 'rotate-180')} />
                            </button>
                          ) : null}
                        </span>
                      </td>
                    ) : null}
                  </tr>
                  {shown ? (
                    <tr id={`${id}-${key}`} data-row={`${key} more`} data-testid="row-more" className="border-b border-line/60 bg-surface-1 last:border-0">
                      <td colSpan={columns.length + 1} className="px-4 pt-1 pb-4">
                        {!detail && left.length ? (
                          <dl className="grid grid-cols-[minmax(6rem,max-content)_1fr] gap-x-6 gap-y-2 text-sm">
                            {left.map(column => (
                              <React.Fragment key={column.key}>
                                <dt className="text-fg-subtle">{column.header}</dt>
                                <dd className="min-w-0">{column.cell(row)}</dd>
                              </React.Fragment>
                            ))}
                          </dl>
                        ) : null}
                        {detail?.(row)}
                      </td>
                    </tr>
                  ) : null}
                </React.Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
      {visible.length === 0 ? (
        <div className="px-6 py-10 text-center text-sm text-fg-subtle">{query ? `Nothing matches “${query}”.` : (empty ?? 'Nothing here yet.')}</div>
      ) : null}
    </div>
  )
}
