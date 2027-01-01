'use client'

import { useEffect } from 'react'
import { keepPreviousData } from '@tanstack/react-query'
import { useWs } from '@/lib/query'
import { useHash } from '@/features/health/pageHooks'
import { parseOverview, type Overview } from '@/features/health/model'
import { OVERVIEW_PAYLOAD } from '@/features/health/overview/checks'
import { parseTrends } from '@/features/health/trends/series'

const OVERVIEW_POLL_MS = 10_000
const DETAIL_POLL_MS = 15_000
// A sample is kept every five minutes; asking for the (large) trend answer more often buys nothing.
export const TRENDS_POLL_MS = 300_000

const selectOverview = (data: { stats: unknown }): Overview => parseOverview(data.stats)

export const useOverview = () =>
  useWs('stats.dashboard.overview', { ...OVERVIEW_PAYLOAD, cards: [...OVERVIEW_PAYLOAD.cards] }, { refetchInterval: OVERVIEW_POLL_MS, staleTime: 5_000, select: selectOverview })

const selectTrends = (data: { stats: unknown }) => parseTrends(data.stats)

// Every recorded series of the last hours. The sparklines, the pinned trends and the inspector's chart share the read of one day.
// While another range is on its way, the one before stays.
export const useTrends = (hours = 24) =>
  useWs('stats.system.trends', { window_hours: hours }, { refetchInterval: TRENDS_POLL_MS, staleTime: 60_000, retry: false, select: selectTrends, placeholderData: keepPreviousData })

export const detailPoll = { refetchInterval: DETAIL_POLL_MS, staleTime: 5_000 } as const

// A link to a section of a detail page (/health/storage#trash): the sections above it grow as their answers arrive, so the
// page holds the section in place until they have, or until somebody scrolls.
export const useHashAnchor = (pathname: string) => {
  const id = useHash()
  useEffect(() => {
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
  }, [pathname, id])
}
