'use client'

import { useWs } from '@/lib/query'
import { keepPreviousData } from '@tanstack/react-query'
import { parseTrends, type DayTrends } from '@/features/health/trends/series'

// The recorded series of a vault in words for people, in the order they are shown; `bucket`: only where there is one to sync with.
export const VAULT_SERIES: { key: string; label: string; bucket?: boolean }[] = [
  { key: 'capacity_logical_size', label: 'Stored' },
  { key: 'storage_vault_size_bytes', label: 'On disk' },
  { key: 'activity_mutations_24h', label: 'Changes in 24 hours' },
  { key: 'sync_bytes_24h', label: 'Sent and received in 24 hours', bucket: true },
  { key: 'sync_errors_24h', label: 'Failed syncs in 24 hours', bucket: true },
  { key: 'retention_trash_bytes', label: 'In the trash' },
]
const LABEL = new Map(VAULT_SERIES.map(s => [s.key, s.label]))

const named = (data: { stats: unknown }): DayTrends => {
  const trends = parseTrends(data.stats)
  for (const [key, trend] of trends.series) trend.label = LABEL.get(key) ?? trend.label
  return trends
}

// A reading is kept every five minutes. While another range is on its way, the one before stays.
export const useVaultTrends = (vaultId: number, hours: number) =>
  useWs('stats.vault.trends', { vault_id: vaultId, window_hours: hours }, { refetchInterval: 300_000, staleTime: 60_000, retry: false, select: named, placeholderData: keepPreviousData })
