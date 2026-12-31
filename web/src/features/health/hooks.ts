'use client'

import { useEffect, useState } from 'react'
import { useWs } from '@/lib/query'
import { parseOverview, type Card, type Overview } from '@/features/health/model'
import { OVERVIEW_PAYLOAD } from '@/features/health/overview/checks'
import { parseTrends } from '@/features/health/overview/trends'

const OVERVIEW_POLL_MS = 10_000
const DETAIL_POLL_MS = 15_000
// A sample is kept every five minutes; asking for the (large) trend answer more often buys nothing.
export const TRENDS_POLL_MS = 300_000

const selectOverview = (data: { stats: unknown }): Overview => parseOverview(data.stats)

export const useOverview = () =>
  useWs('stats.dashboard.overview', { ...OVERVIEW_PAYLOAD, cards: [...OVERVIEW_PAYLOAD.cards] }, { refetchInterval: OVERVIEW_POLL_MS, staleTime: 5_000, select: selectOverview })

const selectTrends = (data: { stats: unknown }) => parseTrends(data.stats)

// Every recorded series of the last day: the sparklines, the pinned trends and the inspector's chart share this one read.
export const useDayTrends = () =>
  useWs('stats.system.trends', { window_hours: 24 }, { refetchInterval: TRENDS_POLL_MS, staleTime: 60_000, retry: false, select: selectTrends })

// Backend severity and issues for a detail page's cards: a small "tiles" overview (no trend series).
export const useHealthCards = (ids: string[], refetchInterval = DETAIL_POLL_MS) => {
  const query = useWs(
    'stats.dashboard.overview',
    { scope: 'system', mode: 'detail', cards: ids.map(id => ({ id, variant: 'tiles', size: '2x1' })) },
    { refetchInterval, staleTime: 5_000, select: selectOverview },
  )
  const byId = new Map<string, Card>((query.data?.cards ?? []).map(card => [card.id, card]))
  return { cards: byId, pending: query.isPending, query }
}

export const detailPoll = { refetchInterval: DETAIL_POLL_MS, staleTime: 5_000 } as const

export const usePageVisible = () => {
  const [visible, setVisible] = useState(true)
  useEffect(() => {
    const update = () => setVisible(document.visibilityState === 'visible')
    update()
    document.addEventListener('visibilitychange', update)
    return () => document.removeEventListener('visibilitychange', update)
  }, [])
  return visible
}

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

// A link to a section of a detail page (/health/storage#database): the sections above it grow as their answers arrive, so the
// page holds the section in place until they have, or until somebody scrolls.
export const useHashAnchor = (pathname: string) => {
  useEffect(() => {
    const id = decodeURIComponent(window.location.hash.slice(1))
    if (!id) return
    const hold = () => document.getElementById(id)?.scrollIntoView({ block: 'start', behavior: 'instant' })
    const observer = new ResizeObserver(hold)
    observer.observe(document.body)
    const events = ['wheel', 'touchstart', 'keydown', 'pointerdown'] as const
    const stop = () => {
      observer.disconnect()
      clearTimeout(timer)
      events.forEach(e => window.removeEventListener(e, stop))
    }
    const timer = setTimeout(stop, 5_000)
    events.forEach(e => window.addEventListener(e, stop, { passive: true }))
    return stop
  }, [pathname])
}
