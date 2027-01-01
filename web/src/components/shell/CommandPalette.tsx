'use client'

import React, { useMemo, useRef, useState } from 'react'
import { useRouter } from 'next/navigation'
import { Command } from 'cmdk'
import * as RD from '@radix-ui/react-dialog'
import { useCommandPalette } from '@/components/shell/commandPaletteStore'
import { useEntries, type Item } from '@/components/shell/palette/entries'
import { search, type Kind, type Mark } from '@/components/shell/palette/search'
import { Kbd } from '@/components/ui/Badge'
import { DialogOverlay, FromCaller, focusCaller } from '@/components/ui/Dialog'
import { Leaves } from '@/components/ui/Leaves'
import { MagnifyingGlassIcon } from '@/components/ui/icons'
import { MOD_KEY } from '@/lib/platform'

const HEADING: Record<Kind, string> = {
  recent: 'Where you were',
  action: 'Do something',
  page: 'Go to',
  vault: 'Vaults',
  user: 'Users',
  group: 'Groups',
  share: 'Share links',
  setting: 'Settings',
  finding: 'Health findings',
  trend: 'Trends',
}

// The letters that were found stand out.
const Name = ({ text, marks }: { text: string; marks: Mark[] }) => {
  const parts: React.ReactNode[] = []
  let at = 0
  for (const [from, to] of marks) {
    parts.push(text.slice(at, from), <mark key={from} className="bg-transparent font-medium text-accent-text">{text.slice(from, to)}</mark>)
    at = to
  }
  return <>{parts}{text.slice(at)}</>
}

const Row = ({ item, marks = [], onPick }: { item: Item; marks?: Mark[]; onPick: (item: Item) => void }) => (
  <Command.Item
    value={item.id}
    onSelect={() => onPick(item)}
    className="group flex h-10 cursor-default items-center gap-3 rounded-md px-3 text-sm text-fg-muted data-[selected=true]:slide-picked data-[selected=true]:text-fg [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-fg-subtle data-[selected=true]:[&_svg]:text-accent-text">
    <item.icon aria-hidden />
    <span className="min-w-0 truncate">
      <Name text={item.label} marks={marks} />
    </span>
    {item.hint ? <span className="ml-auto min-w-0 shrink-[2] truncate pl-3 text-xs text-fg-faint">{item.hint}</span> : null}
  </Command.Item>
)

const Group = ({ kind, children }: { kind: Kind; children: React.ReactNode }) => (
  <Command.Group
    heading={HEADING[kind]}
    className="[&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:pt-2.5 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:tracking-wider [&_[cmdk-group-heading]]:text-fg-faint [&_[cmdk-group-heading]]:uppercase">
    {children}
  </Command.Group>
)

const Keys = ({ keys, children }: { keys: string[]; children: React.ReactNode }) => (
  <span className="inline-flex items-center gap-1">
    {keys.map(k => (
      <Kbd key={k}>{k}</Kbd>
    ))}
    <span className="ml-0.5">{children}</span>
  </span>
)

const Palette = () => {
  const router = useRouter()
  const setOpen = useCommandPalette(state => state.setOpen)
  const { pages, actions, things, recent } = useEntries()
  const [typed, setTyped] = useState('')
  const [picked, setPicked] = useState<string | null>(null)
  // Held with the press that chooses: open it in a new tab.
  const apart = useRef(false)

  const sections = useMemo(() => {
    if (typed.trim()) return search([...pages, ...actions, ...things], typed)
    const all = (kind: Kind, items: Item[]) => ({ kind, hits: items.map(entry => ({ entry, points: 0, marks: [] as Mark[] })) })
    return [all('recent', recent.slice(0, 5)), all('action', actions.filter(a => a.href).slice(0, 5)), all('page', pages)].filter(s => s.hits.length)
  }, [typed, pages, actions, things, recent])
  const ids = sections.flatMap(s => s.hits.map(h => h.entry.id))
  // What was pointed at, for as long as it is there; else the best hit.
  const value = picked && ids.includes(picked) ? picked : (ids[0] ?? '')

  const pick = (item: Item) => {
    const tab = apart.current
    apart.current = false
    if (tab && item.href) {
      window.open(item.href, '_blank', 'noopener')
      return
    }
    setOpen(false)
    if (item.run) return item.run()
    if (!item.href) return
    const [path, ask] = item.href.split('#')
    // The anchor of a setting or a trend is the page's own; the rest is asked of the page that opens.
    if (ask && item.kind !== 'setting' && item.kind !== 'trend') {
      useCommandPalette.setState({ called: ask })
      router.push(path)
    } else {
      router.push(item.href)
      // On the page one is on, a new anchor comes without an event.
      if (ask) setTimeout(() => window.dispatchEvent(new Event('hashchange')), 100)
    }
  }
  const hold = (event: React.KeyboardEvent | React.PointerEvent) => {
    apart.current = event.metaKey || event.ctrlKey
  }

  return (
    <Command label="Search and commands" loop shouldFilter={false} vimBindings={false} value={value} onValueChange={setPicked} onKeyDownCapture={hold} onPointerDownCapture={hold} onClickCapture={event => (apart.current = event.metaKey || event.ctrlKey)}>
      <div className="flex items-center gap-3 border-b border-line px-4">
        <MagnifyingGlassIcon className="size-4 text-fg-subtle" aria-hidden />
        <Command.Input
          autoFocus
          value={typed}
          onValueChange={text => {
            setTyped(text)
            setPicked(null)
          }}
          placeholder="Search, jump or do something…"
          className="h-12 min-w-0 flex-1 bg-transparent text-[15px] text-fg placeholder:text-fg-faint focus:outline-none"
        />
      </div>
      <Command.List className="h-[min(60dvh,26rem,calc(var(--cmdk-list-height)+0.75rem))] overflow-y-auto overscroll-contain scroll-py-9 p-1.5 transition-[height] duration-instant scrollbar-thin [&>[cmdk-list-sizer]]:slide-list">
        <Command.Empty className="px-3 py-9 text-center text-sm text-fg-subtle">
          Nothing is called “{typed.trim()}” here. Files are searched inside their vault.
        </Command.Empty>
        {sections.map(section => (
          <Group key={section.kind} kind={section.kind}>
            {section.hits.map(hit => (
              <Row key={hit.entry.id} item={hit.entry} marks={hit.marks} onPick={pick} />
            ))}
          </Group>
        ))}
      </Command.List>
      <div aria-hidden className="hidden items-center gap-4 border-t border-line px-4 py-2 text-xs text-fg-faint sm:flex">
        <Keys keys={['↑', '↓']}>choose</Keys>
        <Keys keys={['↵']}>open</Keys>
        <Keys keys={[MOD_KEY, '↵']}>in a new tab</Keys>
        <span className="ml-auto">
          <Keys keys={['esc']}>close</Keys>
        </span>
      </div>
    </Command>
  )
}

export const CommandPalette = () => {
  const open = useCommandPalette(state => state.open)
  const setOpen = useCommandPalette(state => state.setOpen)
  const caller = useRef<HTMLElement>(null)
  return (
    <RD.Root open={open} onOpenChange={setOpen}>
      <RD.Portal>
        <DialogOverlay className="bg-black/55 backdrop-blur-[2px]" />
        <RD.Content
          aria-describedby={undefined}
          onCloseAutoFocus={focusCaller(caller)}
          className="glass-strong fixed top-[12vh] left-1/2 z-[61] w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2 animate-grow-in overflow-hidden rounded-panel [animation-duration:var(--duration-quick)] focus:outline-none data-leaving:animate-shrink-out max-sm:top-3">
          <FromCaller callerRef={caller} />
          <RD.Title className="sr-only">Search and commands</RD.Title>
          <Palette />
          <Leaves />
        </RD.Content>
      </RD.Portal>
    </RD.Root>
  )
}
