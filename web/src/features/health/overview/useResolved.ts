'use client'

import { useCallback, useState } from 'react'
import type { Finding } from '@/features/health/findings/model'
import { keyOf, resolvedSince, type Resolved } from '@/features/health/overview/resolved'

export interface ResolvedFinding extends Resolved<Finding> {
  // Epoch seconds: the server's answer that no longer had it.
  at: number
}

// What cleared since the last answer, for as long as its card says so. The first answer clears nothing, and neither does one
// that couldn't be had. Worked out while rendering: with an effect the card was gone for one render, so the page jumped up by its
// height and the card unfolded once more to say that it was resolved.
export const useResolved = (attention: Finding[] | undefined, raised: Finding[] | undefined, checkedAt: number) => {
  const [resolved, setResolved] = useState<ResolvedFinding[]>([])
  const [seen, setSeen] = useState<{ attention: Finding[]; raised: Finding[] } | null>(null)
  if (attention && raised && (seen?.attention !== attention || seen.raised !== raised)) {
    setSeen({ attention, raised })
    const cleared = seen ? resolvedSince(seen.attention, raised) : []
    const again = new Set(raised.map(keyOf))
    const kept = resolved.filter(r => !again.has(keyOf(r.finding)))
    if (cleared.length || kept.length !== resolved.length) setResolved([...kept, ...cleared.map(r => ({ ...r, at: checkedAt }))])
  }
  const drop = useCallback((gone: ResolvedFinding) => setResolved(prev => prev.filter(r => r !== gone)), [])
  return [resolved, drop] as const
}
