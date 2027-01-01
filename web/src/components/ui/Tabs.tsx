'use client'

import React, { useEffect, useRef } from 'react'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { cn } from '@/util/cn'

// Tabs that are links, and the segmented control. The ones with panels of their own are in PanelTabs.tsx: they bring Radix along, which
// the first load of a page with links has no use for.

export const listClass = 'flex max-w-full gap-1 slide-strip scroll-edges-x overflow-x-auto border-b border-line [scrollbar-width:none] after:bottom-0 after:h-0.5 after:bg-accent'
export const tabClass =
  '-mb-px inline-flex h-10 shrink-0 items-center gap-2 border-b-2 border-transparent px-3 text-sm text-fg-subtle transition-colors hover:text-fg data-[state=active]:slide-chosen data-[state=active]:text-fg aria-[current=page]:slide-chosen aria-[current=page]:text-fg not-supports-[anchor-scope:--chosen]:data-[state=active]:border-accent not-supports-[anchor-scope:--chosen]:aria-[current=page]:border-accent [&_svg]:size-4'

// On a phone the strip is wider than the window: the open tab is never the one that is cut off.
export const useOpenTabInView = (open: unknown) => {
  const strip = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const row = strip.current
    if (!row) return
    const show = () => {
      const tab = row.querySelector<HTMLElement>('[aria-current=page],[data-state=active]')
      if (!tab) return
      const [r, t] = [row.getBoundingClientRect(), tab.getBoundingClientRect()]
      if (t.left < r.left || t.right > r.right) row.scrollLeft += t.left - r.left - (r.width - t.width) / 2
    }
    // Its first report comes at once, later ones when the window turns or shrinks.
    const resized = new ResizeObserver(show)
    resized.observe(row)
    return () => resized.disconnect()
  }, [open])
  return strip
}

export interface LinkTab {
  href: string
  label: string
  icon?: React.ComponentType<React.SVGProps<SVGSVGElement>>
  exact?: boolean
}

// Route-backed tabs: each tab is a real URL (back/refresh/deep links work).
export const LinkTabs = ({ tabs, className }: { tabs: LinkTab[]; className?: string }) => {
  const pathname = usePathname() ?? ''
  const strip = useOpenTabInView(pathname)
  return (
    <nav ref={strip} className={cn(listClass, className)} aria-label="Sections">
      {tabs.map(tab => {
        const active = tab.exact ? pathname === tab.href : pathname === tab.href || pathname.startsWith(`${tab.href}/`)
        return (
          <Link key={tab.href} href={tab.href} aria-current={active ? 'page' : undefined} className={tabClass}>
            {tab.icon ? <tab.icon aria-hidden /> : null}
            {tab.label}
          </Link>
        )
      })}
    </nav>
  )
}

// Compact segmented control for filters (e.g. Admin / Vault roles).
export const Segmented = <T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T
  onChange: (value: T) => void
  options: { value: T; label: string }[]
  label: string
}) => (
  <div role="radiogroup" aria-label={label} className="slide-strip scroll-edges-x inline-flex max-w-full overflow-x-auto rounded-control border border-line bg-surface-1 p-0.5 [scrollbar-width:none] after:inset-y-0.5 after:-z-10 after:rounded-[6px] after:bg-surface-3 after:shadow-[inset_0_1px_0_rgb(255_255_255/0.06)] isolate">
    {options.map(option => (
      <button
        key={option.value}
        type="button"
        role="radio"
        aria-checked={value === option.value}
        onClick={() => onChange(option.value)}
        className={cn(
          'h-7 shrink-0 rounded-[6px] px-3 text-[13px] whitespace-nowrap text-fg-subtle transition-colors hover:text-fg',
          value === option.value && 'slide-chosen text-fg not-supports-[anchor-scope:--chosen]:bg-surface-3',
        )}>
        {option.label}
      </button>
    ))}
  </div>
)
