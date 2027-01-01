'use client'

import React, { useEffect, useLayoutEffect, useRef, useState } from 'react'
import Link from 'next/link'
import NextImage from 'next/image'
import { usePathname } from 'next/navigation'
import { cn } from '@/util/cn'
import type { NavItem, NavSection } from '@/components/shell/nav'
import { useUiPrefs } from '@/components/shell/uiPrefs'
import { Tooltip } from '@/components/ui/Tooltip'
import { IconButton } from '@/components/ui/IconButton'
import { BarsIcon, ChevronLeftIcon, MagnifyingGlassIcon } from '@/components/ui/icons'
import { Kbd } from '@/components/ui/Badge'
import dynamic from 'next/dynamic'
import { loadPalette, rememberPlace, useCommandPalette } from '@/components/shell/commandPaletteStore'
import { useHello, useHelloCapability } from '@/lib/hello'
import { useSyncSignal } from '@/components/shell/syncSignal'
import { useCan } from '@/lib/permissions'
import { MOD_KEY } from '@/lib/platform'
import { useVisibleNav } from '@/components/shell/useVisibleNav'
import { UserMenu } from '@/components/shell/UserMenu'
import { ConnectionIndicator } from '@/components/shell/ConnectionIndicator'
import { TopBarExtras } from '@/components/shell/TopBarExtras'
import { InitialPasswordWarning } from '@/components/shell/InitialPasswordWarning'
import { SetupGuideNotice } from '@/components/shell/SetupGuideNotice'
import { StepUpMount } from '@/components/shell/StepUpMount'
import Logo from '@/public/vaulthalla-logo.png'

// Loaded once somebody reaches for it.
const CommandPalette = dynamic(() => loadPalette().then(m => m.CommandPalette), { ssr: false })

// Follows the syncs for the sidebar's Sync entry: loaded once the server says it reports them.
const NavSync = dynamic(() => import('@/features/vaults/progress/NavSync').then(m => m.NavSync), { ssr: false })

// Changes made in a bucket without Vaulthalla: loaded once the server says it lists them.
const OutsideWatch = dynamic(() => import('@/features/outside/OutsideWatch').then(m => m.OutsideWatch), { ssr: false })

// How pages and readings arrive. After the first page: it has nowhere to come from.
const PageMotion = dynamic(() => import('@/components/shell/PageMotion').then(m => m.PageMotion), { ssr: false })

const isActive = (pathname: string, href: string) => pathname === href || pathname.startsWith(`${href}/`)

// Folding the rail leaves every icon where it is: the words fade and the rail closes over them.
const NavLink = ({ item, place, collapsed, onNavigate }: { item: NavItem; place: number; collapsed: boolean; onNavigate?: () => void }) => {
  const pathname = usePathname() ?? ''
  const active = isActive(pathname, item.href)
  return (
    <Tooltip
      content={collapsed ? [item.label, [item.sign?.text, item.waiting?.text].filter(Boolean).join(', ')].filter(Boolean).join(': ') : null}
      side="right"
      wrapperClassName="flex">
      <Link
        href={item.href}
        onClick={onNavigate}
        aria-current={active ? 'page' : undefined}
        className={cn(
          'group relative flex h-9 w-full animate-arrive items-center gap-3 rounded-control px-[13px] text-sm text-fg-muted transition-colors hover:text-fg',
          active ? 'text-fg' : 'hover:bg-surface-2',
        )}
        // They follow each other in when the console opens, and one that turns up later comes the same way.
        style={{ '--arrive': '-10px 0', animationDelay: `${Math.min(place, 8) * 26}ms` } as React.CSSProperties}>
        <item.icon aria-hidden className={cn('size-[18px] shrink-0 text-fg-subtle transition-colors group-hover:text-fg-muted', active && 'text-accent-text group-hover:text-accent-text')} />
        <span className={cn('min-w-0 truncate transition-opacity duration-base', collapsed && 'text-clip opacity-0')}>{item.label}</span>
        {item.sign ? <span className="sr-only">, {item.sign.text}</span> : null}
        {item.sign?.percent != null && !collapsed ? (
          <span aria-hidden className="ml-auto text-xs text-fg-subtle tabular">
            {item.sign.percent}%
          </span>
        ) : null}
        {item.waiting ? (
          <>
            <span className="sr-only">, {item.waiting.text}</span>
            <span
              aria-hidden
              data-testid="nav-waiting"
              className={cn(
                'rounded-full bg-accent-soft text-center text-[11px] leading-4 font-medium text-accent-text tabular',
                collapsed ? 'absolute top-0 right-1.5 min-w-4 px-1' : 'min-w-5 px-1.5',
                !collapsed && item.sign?.percent == null && 'ml-auto',
              )}>
              {item.waiting.count}
            </span>
          </>
        ) : null}
      </Link>
    </Tooltip>
  )
}

// The one mark of the current page. It slides when the page changes, and only then: entries that come and go or the rail
// folding move it at once with the entry it belongs to. Measured by offsets, which an entry animation's scale leaves alone.
const ActiveMarker = () => {
  const ref = useRef<HTMLSpanElement>(null)
  const shownAt = useRef<string | null>(null)
  usePathname() // renders this when the page changes
  // A sidebar that comes into view (a tablet turned on its side) renders nothing and had no place for the marker before.
  const [, place] = useState(0)
  useEffect(() => {
    const seen = new ResizeObserver(() => place(ref.current!.parentElement!.offsetWidth))
    seen.observe(ref.current!.parentElement!)
    return () => seen.disconnect()
  }, [])
  // After every render on purpose: whatever moved an entry rendered the list.
  useLayoutEffect(() => {
    const marker = ref.current
    const nav = marker?.parentElement
    if (!marker || !nav) return
    const link = nav.querySelector<HTMLElement>('[aria-current="page"]')
    marker.hidden = !link
    if (!link) {
      shownAt.current = null
      return
    }
    let top = 0
    for (let el: HTMLElement | null = link; el && el !== nav; el = el.offsetParent as HTMLElement | null) top += el.offsetTop
    const href = link.getAttribute('href')
    const transform = `translateY(${top}px)`
    if (marker.style.transform !== transform) {
      marker.style.transitionProperty = shownAt.current !== null && shownAt.current !== href ? 'transform' : 'none'
      marker.style.transform = transform
      // A short window shows only part of the list: the current page is in the part that shows.
      link.scrollIntoView({ block: 'nearest' })
    }
    shownAt.current = href
  })
  return (
    <span
      ref={ref}
      hidden
      aria-hidden
      data-testid="nav-marker"
      className="pointer-events-none absolute inset-x-0 top-0 h-9 rounded-control bg-selection duration-base ease-snap before:absolute before:top-2 before:bottom-2 before:-left-2 before:w-[3px] before:rounded-full before:bg-accent before:shadow-[0_0_10px_var(--accent-glow)]"
    />
  )
}

// Folded, a section's name is a line, so what is below moves up a little: it glides, and the marker with it.
const useGlide = (collapsed: boolean) => {
  const nav = useRef<HTMLElement>(null)
  const was = useRef<{ collapsed: boolean; tops: Map<Element, number> } | null>(null)
  useLayoutEffect(() => {
    const parts = [...(nav.current?.querySelectorAll<HTMLElement>('[data-part]') ?? [])]
    const tops = new Map(parts.map(el => [el, el.offsetTop]))
    const before = was.current
    was.current = { collapsed, tops }
    if (!before || before.collapsed === collapsed || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    for (const el of parts) {
      const by = (before.tops.get(el) ?? el.offsetTop) - el.offsetTop
      if (!by) continue
      const marker = el.querySelector('[aria-current="page"]') && nav.current?.querySelector('[data-testid="nav-marker"]')
      for (const it of [el, marker]) if (it) it.animate([{ translate: `0 ${by}px` }, {}], { duration: 220, easing: 'cubic-bezier(0.2, 0.8, 0.2, 1)' })
    }
  })
  return nav
}

export const NavSections = ({ sections, collapsed, onNavigate }: { sections: NavSection[]; collapsed: boolean; onNavigate?: () => void }) => {
  let place = 0
  return (
    <nav ref={useGlide(collapsed)} aria-label="Main" className="relative flex flex-col gap-5">
      <ActiveMarker />
      {sections.map((section, index) => (
        <div key={section.label ?? index} className="flex flex-col">
          {section.label ? (
            collapsed ? (
              <div aria-hidden className="mx-auto mb-2 h-px w-6 animate-fade-in bg-line" />
            ) : (
              <div className="mb-1.5 animate-fade-in truncate px-[13px] text-[11px] font-medium tracking-wider text-fg-faint uppercase">{section.label}</div>
            )
          ) : null}
          <div data-part className="flex flex-col gap-0.5">
            {section.items.map(item => (
              <NavLink key={item.href} item={item} place={place++} collapsed={collapsed} onNavigate={onNavigate} />
            ))}
          </div>
        </div>
      ))}
    </nav>
  )
}

export const Brand = ({ collapsed }: { collapsed: boolean }) => (
  <Link href="/files" className="flex min-w-0 items-center gap-2.5 rounded-control px-[7px] py-1">
    <NextImage src={Logo} alt="" width={30} height={30} priority className="size-[30px] shrink-0 drop-shadow-[0_0_10px_rgb(34_211_238/0.25)]" />
    <span className={cn('wordmark text-base text-fg transition-opacity duration-base', collapsed && 'opacity-0')}>Vaulthalla</span>
  </Link>
)

const Rail = () => {
  const sections = useVisibleNav()
  const collapsed = useUiPrefs(state => state.railCollapsed)
  const setCollapsed = useUiPrefs(state => state.setRailCollapsed)
  return (
    <aside
      className={cn(
        'sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-line bg-rail transition-[width] duration-base ease-enter md:flex',
        collapsed ? 'w-[68px]' : 'w-60',
      )}>
      <div className="flex h-14 items-center overflow-hidden px-3">
        <Brand collapsed={collapsed} />
      </div>
      {/* Folded, the list reaches over the page beside it: a list that scrolls cuts off what stands out of it, and the entries' tips do.
          That part lets every press through. */}
      <div
        data-rail-list
        className={cn(
          'min-h-0 flex-1 scroll-edges-y scroll-py-10 overflow-y-auto py-3 pl-3',
          collapsed ? 'pointer-events-none -mr-80 pr-[calc(20rem+0.75rem)] [scrollbar-width:none] *:pointer-events-auto' : 'pr-3 scrollbar-thin',
        )}>
        <NavSections sections={sections} collapsed={collapsed} />
      </div>
      <div className={cn('flex items-center justify-between border-t border-line px-3 py-2.5', collapsed && 'flex-col gap-2 px-0')}>
        <span className="font-mono text-[11px] text-fg-faint" title="Web console version">
          v{process.env.NEXT_PUBLIC_VAULTHALLA_VERSION}
        </span>
        <IconButton
          label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          icon={ChevronLeftIcon}
          size="icon-sm"
          className={cn('[&_svg]:transition-transform [&_svg]:duration-base', collapsed && '[&_svg]:rotate-180')}
          onClick={() => setCollapsed(!collapsed)}
        />
      </div>
    </aside>
  )
}

// The mobile navigation sheet (Radix dialog) loads on first tap.
const MobileNavSheet = dynamic(() => import('@/components/shell/MobileNav').then(m => m.MobileNavSheet), { ssr: false })

const MobileNav = () => {
  const [open, setOpen] = useState(false)
  const [armed, setArmed] = useState(false)
  return (
    <>
      <IconButton
        label="Open navigation"
        icon={BarsIcon}
        className="md:hidden"
        tooltip={false}
        onClick={() => {
          setArmed(true)
          setOpen(true)
        }}
      />
      {armed ? <MobileNavSheet open={open} onOpenChange={setOpen} /> : null}
    </>
  )
}

const SearchTrigger = () => {
  const open = useCommandPalette(state => state.setOpen)
  return (
    <button
      type="button"
      onPointerEnter={() => void loadPalette()}
      onFocus={() => void loadPalette()}
      onClick={() => open(true)}
      className="flex h-9 w-full max-w-md items-center gap-2.5 rounded-control border border-line bg-surface-1 px-3 text-sm text-fg-faint transition-colors hover:border-line-strong hover:text-fg-subtle max-sm:w-9 max-sm:justify-center max-sm:px-0 max-sm:text-fg-muted">
      <MagnifyingGlassIcon className="size-4" aria-hidden />
      <span className="flex-1 truncate text-left max-sm:sr-only">
        Search or jump to…
      </span>
      <span className="hidden items-center gap-1 sm:flex">
        <Kbd>{MOD_KEY}</Kbd>
        <Kbd>K</Kbd>
      </span>
    </button>
  )
}

const TopBar = () => (
  <header className="sticky top-0 z-40 flex h-14 items-center gap-3 border-b border-line bg-bg/70 px-3 backdrop-blur-xl sm:px-5">
    <MobileNav />
    <div className="min-w-0 flex-1">
      <SearchTrigger />
    </div>
    <div className="flex items-center gap-1.5">
      <ConnectionIndicator />
      <TopBarExtras />
      <UserMenu />
    </div>
  </header>
)

const PaletteMount = () => {
  const pathname = usePathname()
  useEffect(() => {
    if (pathname) rememberPlace(pathname)
  }, [pathname])
  const open = useCommandPalette(state => state.open)
  const [mounted, setMounted] = useState(false)
  useEffect(() => {
    if (open) setMounted(true)
  }, [open])
  return mounted ? <CommandPalette /> : null
}

const SyncMount = () => {
  const capable = useHello().data?.capabilities.includes('sync.progress')
  // An older server than the one that was here last.
  useEffect(() => void (capable === false && useSyncSignal.setState({ any: false })), [capable])
  return capable ? <NavSync /> : null
}

// Says what became of downloads of this account's links and gifts.
const TransferNotices = dynamic(() => import('@/features/transfers/TransferNotices').then(m => m.TransferNotices), { ssr: false })

// A linked server that waits for an answer; only super admins are told.
const ProxyNotices = dynamic(() => import('@/features/peers/ProxyNotices').then(m => m.ProxyNotices), { ssr: false })
const ProxyMount = () => (useCan({ superAdmin: true }) ? <ProxyNotices /> : null)

const OutsideMount = () => (useHelloCapability('sync.outside') ? <OutsideWatch /> : null)
const TransfersMount = () => (useHelloCapability('share.transfers') ? <TransferNotices /> : null)

export const AppShell = ({ children }: { children: React.ReactNode }) => (
  <div className="flex min-h-dvh">
    <Rail />
    <div className="flex min-w-0 flex-1 flex-col">
      <TopBar />
      <main id="main" className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
        <div className="mx-auto w-full max-w-[1400px]">
          <InitialPasswordWarning />
          <OutsideMount />
          <SetupGuideNotice />
          {children}
        </div>
      </main>
    </div>
    <PageMotion />
    <PaletteMount />
    <SyncMount />
    <TransfersMount />
    <ProxyMount />
    <StepUpMount />
  </div>
)
