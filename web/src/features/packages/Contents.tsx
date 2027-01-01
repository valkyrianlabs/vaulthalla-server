'use client'

import React from 'react'
import { cn } from '@/util/cn'
import { formatBytes } from '@/lib/format'
import { GiftIcon, RotateLeftIcon, XmarkIcon } from '@/components/ui/icons'
import { FileIcon } from '@/features/files/FileIcon'
import { parentOf } from '@/features/files/entries'
import { NAME } from '@/features/packages/name'
import type { PackageInfo } from '@/features/packages/model'
import { countFiles, groupTotals, groupsOf, setEntry, totals, type Picked, type Selection } from '@/features/packages/selection'

export const PickedIcon = ({ item, className }: { item: Pick<Picked, 'name' | 'kind'>; className?: string }) => (
  <FileIcon className={className} entry={{ key: item.name, id: 0, name: item.name, path: item.name, kind: item.kind, size: null, mime: null, modified: 0 }} />
)

// What is in the package so far: every pick, what a folder brings with it, and what was left out of it. `packed`: it was
// sent and nothing else was picked since, so its numbers are those of what was packed, not of what the folders hold now.
export const ContentsPanel = ({ selection, packed, onChange, className, footer }: {
  selection: Selection
  packed?: Pick<PackageInfo, 'contents' | 'files' | 'size'>
  onChange: (s: Selection) => void
  className?: string
  footer?: React.ReactNode
}) => {
  const groups = groupsOf(selection)
  const { size, files } = packed ?? totals(selection)
  // What was picked and what was packed are in the same order, unless something is gone from one of them.
  const packedOf = (i: number) => (packed?.contents.length === groups.length ? packed.contents[i] : { size: null, files: null })
  return (
    <section aria-label={`In this ${NAME.one}`} className={cn('panel flex min-h-0 flex-col overflow-hidden', className)}>
      <header className="flex items-baseline justify-between gap-3 border-b border-line px-4 py-3">
        <h2 className="text-[15px] font-semibold text-fg">In this {NAME.one}</h2>
        {groups.length ? (
          <button type="button" className="text-xs text-fg-subtle hover:text-fg" onClick={() => onChange([])}>
            Clear
          </button>
        ) : null}
      </header>
      {groups.length ? (
        <ul className="min-h-0 flex-1 divide-y divide-line/60 overflow-y-auto scrollbar-thin">
          {groups.map((group, i) => {
            const { root, exceptions } = group
            const sum = packed ? packedOf(i) : groupTotals(group)
            const where = parentOf(root.path).split('/').filter(Boolean).join(' › ')
            return (
              <li key={root.id} className="px-4 py-3">
                <div className="flex items-start gap-3">
                  <PickedIcon item={root} className="mt-0.5" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-baseline gap-3">
                      <span className="min-w-0 flex-1 truncate text-sm text-fg" title={root.path}>
                        {root.name}
                      </span>
                      <span className="shrink-0 text-xs text-fg-muted tabular">{sum.size === null ? '' : formatBytes(sum.size)}</span>
                    </div>
                    <p className="mt-0.5 truncate text-xs text-fg-subtle">
                      {root.kind === 'dir' ? `${exceptions.length || packed ? '' : 'Everything in it, '}${countFiles(sum.files)}` || 'Folder' : where ? `from ${where}` : 'File'}
                    </p>
                    {exceptions.length ? (
                      <ul className="mt-1.5 space-y-0.5 border-l border-line pl-2.5">
                        {exceptions.map(rule => (
                          <li key={rule.id} className="flex items-center gap-2 text-xs text-fg-subtle">
                            <span className="min-w-0 flex-1 truncate" title={rule.path}>
                              {rule.include ? 'with ' : 'without '}
                              <span className="text-fg-muted">{rule.name}</span>
                            </span>
                            <button
                              type="button"
                              aria-label={rule.include ? `Leave out ${rule.name}` : `Put ${rule.name} back`}
                              title={rule.include ? 'Leave it out' : 'Put it back'}
                              onClick={() => onChange(setEntry(selection, rule, !rule.include))}
                              className="rounded p-1 hover:bg-surface-3">
                              <RotateLeftIcon className="size-3" aria-hidden />
                            </button>
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                  <button
                    type="button"
                    aria-label={`Remove ${root.name}`}
                    onClick={() => onChange(setEntry(selection, root, false))}
                    className="-mt-0.5 -mr-1.5 rounded-md p-1.5 hover:bg-surface-3">
                    <XmarkIcon className="size-3.5 text-fg-subtle" aria-hidden />
                  </button>
                </div>
              </li>
            )
          })}
        </ul>
      ) : (
        <div className="flex min-h-40 flex-1 flex-col items-center justify-center px-6 text-center max-lg:min-h-0 max-lg:py-3">
          <GiftIcon className="mb-3 size-6 text-fg-faint" aria-hidden />
          <p className="text-sm text-fg-muted">Nothing in it yet</p>
          <p className="mt-1 max-w-56 text-xs text-fg-subtle">Tick files, or whole folders, from anywhere in the vault.</p>
        </div>
      )}
      <footer className="border-t border-line px-4 py-3">
        <p role="status" className="flex items-baseline justify-between gap-3 tabular">
          <span className="text-sm text-fg-subtle">{files ? countFiles(files) : groups.length ? '' : 'Nothing picked'}</span>
          <span className="text-lg font-semibold text-fg">{size === null || !groups.length ? '' : formatBytes(size)}</span>
        </p>
        {footer}
      </footer>
    </section>
  )
}
