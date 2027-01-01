'use client'

import { useMemo } from 'react'
import type { Item } from '@/components/shell/palette/entries'
import { ChartLineIcon, CircleExclamationIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { FINDINGS_PAYLOAD } from '@/features/health/findings/model'
import { keyOf } from '@/features/health/overview/resolved'
import { parseTrends, readingOf } from '@/features/health/trends/series'
import { formatUnit } from '@/features/health/units'
import { useHelloCapability } from '@/lib/hello'
import { useWs } from '@/lib/query'

const STATE: Record<string, string> = { acknowledged: 'Acknowledged. ', silenced: 'Silenced. ' }
const select = (data: { stats: unknown }) => parseTrends(data.stats)

// What Health found, and every metric the server records: each opens on Health as a click there would. Both are the reads Health
// itself uses, so what it has on hand isn't asked again.
export const useHealthEntries = (may: boolean): Item[] => {
  const held = { staleTime: 60_000, retry: false }
  const capable = useHelloCapability('health.findings', may)
  const findings = useWs('health.findings.list', FINDINGS_PAYLOAD, { ...held, enabled: may && capable }).data?.health.findings
  const trends = useWs('stats.system.trends', { window_hours: 24 }, { ...held, staleTime: 300_000, enabled: may, select }).data
  return useMemo(
    () => [
      ...(findings ?? []).map((f): Item => ({
        id: `finding:${keyOf(f)}`, kind: 'finding', label: f.class_title || f.title, hint: `${STATE[f.state] ?? ''}${f.message}`, words: `health finding problem ${f.title}`,
        icon: f.severity === 'error' ? CircleExclamationIcon : TriangleExclamationIcon, href: `/health?finding=${encodeURIComponent(keyOf(f))}`, weight: f.state === 'active' ? 2 : -8,
      })),
      ...[...(trends?.series.values() ?? [])].flatMap((t): Item[] => {
        const now = readingOf(t)
        return now === null ? [] : [{ id: `trend:${t.key}`, kind: 'trend', label: t.label, hint: formatUnit(now, t.unit), words: 'chart metric history', icon: ChartLineIcon, href: `/health?trend=${encodeURIComponent(t.key)}`, weight: -2 }]
      }),
    ],
    [findings, trends],
  )
}
