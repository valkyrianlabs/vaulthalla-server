'use client'

// How pages arrive, for the whole console in one place and loaded after the first page: a page comes from the side it lies on
// (further down in the sidebar, deeper, the next tab), what was a placeholder fades into what it stood for, and nothing loops
// while the tab is hidden or the server doesn't answer. Nothing is held back for it: all of it happens to what is there already.

import { useEffect, useLayoutEffect, useRef } from 'react'
import { usePathname } from 'next/navigation'
import { arrive, reducedMotion } from '@/components/ui/arrive'
import { useConnectionStatus } from '@/components/shell/ConnectionIndicator'
import { cameFrom, sameVault, type Place } from '@/components/shell/pageSide'

const MOST_ROWS = 10

const placeIn = (nav: Element | null | undefined): Place | null => {
  const links = [...(nav?.querySelectorAll('a') ?? [])]
  return nav ? { list: links.map(a => a.getAttribute('href')).join(), index: links.findIndex(a => a.ariaCurrent === 'page') } : null
}

const pageRoot = () => document.querySelector('#main > div')
const tabsIn = (root: Element) => root.querySelector('nav[aria-label="Sections"]')

// A transform would carry along what is fixed to the window.
const come = (el: Element, from: string) => arrive(el, el.querySelector('[role="dialog"]') ? 'none' : from)

const usePageArrival = (pathname: string) => {
  const known = useRef(new WeakSet<Element>())
  const was = useRef<{ path: string; menu: Place | null; tabs: Place | null } | null>(null)

  // What a page adds to itself later is no new page.
  useEffect(() => {
    const root = pageRoot()
    if (!root) return
    const observer = new MutationObserver(() => [...root.children].forEach(el => known.current.add(el)))
    observer.observe(root, { childList: true })
    return () => observer.disconnect()
  }, [])

  useLayoutEffect(() => {
    const root = pageRoot()
    if (!root) return
    const tabs = tabsIn(root)
    const now = { path: pathname, menu: placeIn(document.querySelector('nav[aria-label="Main"]')), tabs: placeIn(tabs) }
    const before = was.current
    was.current = now
    const fresh = [...root.children].filter(el => !known.current.has(el))
    for (const el of root.children) known.current.add(el)
    if (!before || before.path === pathname || sameVault(before.path, pathname)) return
    // From tab to tab only what is below the tabs changes.
    if (tabs && before.tabs && now.tabs?.list === before.tabs.list) {
      if (now.tabs.index === before.tabs.index) return
      for (let el = tabs.nextElementSibling; el; el = el.nextElementSibling) come(el, now.tabs.index > before.tabs.index ? '14px 0' : '-14px 0')
      return
    }
    const from = cameFrom(before, now)
    for (const el of fresh) come(el, from)
  }, [pathname])
}

const isBones = (node: Node) => node instanceof Element && (node.matches('.skeleton') || node.querySelector('.skeleton') !== null)

// Placeholders gave way: what took their place fades in, the rows of a list and the panels of a page one after the other.
const useReadings = () => {
  useEffect(() => {
    const observer = new MutationObserver(records => {
      const places = new Set(records.filter(r => [...r.removedNodes].some(isBones)).map(r => r.target))
      if (!places.size) return
      for (const { target, addedNodes } of records) {
        // What is on its way in as a whole brings its parts.
        if (!places.has(target) || (target instanceof Element && target.getAnimations().length)) continue
        for (const el of addedNodes) {
          // What brings its own way in, or is on its way out, is left alone.
          if (!(el instanceof HTMLElement) || !el.isConnected || isBones(el) || el.getAnimations().length || el.closest('[data-leaving]')) continue
          arrive(el, 'none')
          if (reducedMotion()) continue
          const rows = el.querySelectorAll('tbody > tr')
          const parts = rows.length ? rows : el.querySelectorAll(':scope > .panel, :scope > div > .panel')
          ;[...parts].slice(0, MOST_ROWS).forEach((part, i) => arrive(part, '0 8px', i * 22))
        }
      }
    })
    observer.observe(document.body, { childList: true, subtree: true })
    return () => observer.disconnect()
  }, [])
}

const useStillness = () => {
  const status = useConnectionStatus()
  const away = status === 'reconnecting' || status === 'closed'
  useEffect(() => {
    const root = document.documentElement
    const set = () => root.toggleAttribute('data-still', away || document.hidden)
    set()
    document.addEventListener('visibilitychange', set)
    return () => {
      document.removeEventListener('visibilitychange', set)
      root.removeAttribute('data-still')
    }
  }, [away])
}

export const PageMotion = () => {
  usePageArrival(usePathname() ?? '')
  useReadings()
  useStillness()
  return null
}
