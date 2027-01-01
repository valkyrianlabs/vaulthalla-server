'use client'

// Everything the page of a vault reads: nine stats.vault.* commands, its recovery mode and what Health found about it. One cached read
// per command, polled while this tab is on the screen.

import { useEffect, useMemo, useState } from 'react'
import { useWs } from '@/lib/query'
import { isAway, isWsError, errorMessage } from '@/lib/ws/errors'
import { formatTime } from '@/lib/format'
import { useHelloCapability } from '@/lib/hello'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { useConnectionStatus, useUnreachable } from '@/components/shell/ConnectionIndicator'
import { useHealthFindings } from '@/features/health/findings/queries'
import { splitFindings } from '@/features/health/findings/model'
import { useResolved } from '@/features/health/overview/useResolved'
import { keyOf } from '@/features/health/overview/resolved'
import { STATS_POLL_MS, useVaultBackend } from '@/features/vaults/VaultShell'
import type { VaultDetail } from '@/features/vaults/model'
import { syncTrouble } from '@/features/vaults/troubles'
import { aboutVault, vaultHeadline, vaultRows, type Reading, type Readings, type RecoveryMode, type VaultCheckRow } from '@/features/vaults/overview/checks'
import { useVaultTrends } from '@/features/vaults/overview/trends'
import type { ActivityStats, OperationStats, PricingStats, RecoveryStats, RetentionStats, SecurityStats, ShareStats, StorageStats, SyncHealthStats, VaultStatsPayload } from '@/features/vaults/overview/types'

const poll = { refetchInterval: STATS_POLL_MS, retry: false } as const

// Not for this role, or a command this server doesn't have yet.
const isHidden = (error: unknown) => isWsError(error, 'denied', 'unauthorized') || (isWsError(error) && /unknown command/i.test(error.message))

const reading = <T,>(q: { data: unknown; error: unknown; isPending: boolean }): Reading<T> =>
  // What was read before the server went away stays readable.
  q.data !== undefined && (!q.error || isAway(q.error)) ? { state: 'ready', data: q.data as T | null }
  : q.isPending ? { state: 'loading' }
  : isHidden(q.error) ? { state: 'hidden' }
  : { state: 'failed', error: isAway(q.error) ? 'It doesn’t answer.' : errorMessage(q.error) }

// The page waits this long for everything to be known. Then it shows what there is.
const PATIENCE_MS = 1_500

export const useVaultState = (vault: VaultDetail) => {
  const vault_id = vault.id
  const payload = { vault_id }
  const base = useWs('stats.vault', payload, { ...poll, select: d => d.stats })
  const sync = useWs('stats.vault.sync', payload, { ...poll, select: d => d.stats })
  const backup = useWs('stats.vault.recovery', payload, { ...poll, select: d => d.stats })
  const security = useWs('stats.vault.security', payload, { ...poll, select: d => d.stats })
  const activity = useWs('stats.vault.activity', payload, { ...poll, select: d => d.stats })
  const shares = useWs('stats.vault.shares', payload, { ...poll, select: d => d.stats })
  const operations = useWs('stats.vault.operations', payload, { ...poll, select: d => d.stats })
  const retention = useWs('stats.vault.retention', payload, { ...poll, select: d => d.stats })
  const pricing = useWs('stats.vault.pricing', payload, { ...poll, select: d => d.stats })
  const recovery = useWs('vault.recovery.status', payload, { refetchInterval: 60_000, retry: false, select: d => d.status })
  const storage = useVaultBackend(vault_id)
  const trends = useVaultTrends(vault_id, 24)
  const all = [base, sync, backup, security, activity, shares, operations, retention, pricing, recovery, storage]

  const readings: Readings = {
    base: reading<VaultStatsPayload>(base),
    storage: reading<StorageStats>(storage),
    retention: reading<RetentionStats>(retention),
    sync: reading<SyncHealthStats>(sync),
    activity: reading<ActivityStats>(activity),
    operations: reading<OperationStats>(operations),
    security: reading<SecurityStats>(security),
    backup: reading<RecoveryStats>(backup),
    recovery: reading<RecoveryMode>(recovery),
    shares: reading<ShareStats>(shares),
    pricing: reading<PricingStats>(pricing),
  }

  // What Health found, for those who may read it. An older server has no such list: then the rows speak for themselves.
  const canView = useCan(STATS_VIEW)
  const asks = useHelloCapability('health.findings', canView) && canView
  const listed = useHealthFindings(asks)
  const health = listed.data
  const about = useMemo(() => (health ? aboutVault(health.findings, vault_id) : undefined), [health, vault_id])
  const attention = useMemo(() => about && health && splitFindings({ ...health, findings: about }).attention, [about, health])
  const [resolved, dropResolved] = useResolved(attention, health?.findings, health?.checked_at ?? 0)

  const connection = useConnectionStatus()
  const unreachable = useUnreachable() || all.every(q => isAway(q.error))
  const facts = { id: vault_id, hasBucket: vault.type === 's3', active: vault.is_active, quota: vault.quota, trouble: vault.is_active ? syncTrouble(vault.sync_state) : null }
  const { rows, refused } = vaultRows(facts, readings, about ?? [])

  const [patient, setPatient] = useState(true)
  useEffect(() => {
    const timer = setTimeout(() => setPatient(false), PATIENCE_MS)
    return () => clearTimeout(timer)
  }, [])
  // Once it stands, a reading that is asked again doesn't take it down.
  const waiting = patient && !unreachable && (all.some(q => q.isPending) || (asks && listed.isPending))
  const [stood, setStood] = useState(false)
  if (!waiting && !stood) setStood(true)

  const known = rows.map(r => r.row).filter((r): r is VaultCheckRow => r !== undefined)
  const read = Math.max(...all.map(q => q.dataUpdatedAt))
  const lastRead = read > 0 ? formatTime(read) : null
  return {
    readings,
    // Without the server nobody knows whether it is still so.
    rows: unreachable ? rows.map(({ id, row }) => ({ id, row: row && { ...row, state: 'unknown' as const } })) : rows,
    refused,
    headline:
      unreachable ? { state: 'unknown' as const, title: 'Can’t reach the server', detail: known.length ? null : 'It may be restarting. This page reconnects on its own.' }
      : known.length < rows.length ? null
      : vaultHeadline(facts, known, about ?? []),
    health,
    attention: attention ?? [],
    raised: (key: string) => health?.findings.find(f => keyOf(f) === key),
    resolved,
    dropResolved,
    trends,
    stands: stood,
    unreachable,
    live: connection === 'open' && !unreachable && read > 0,
    lastRead,
    retry: () => void Promise.all(all.filter(q => q.isError).map(q => q.refetch())),
  }
}
export type VaultState = ReturnType<typeof useVaultState>
