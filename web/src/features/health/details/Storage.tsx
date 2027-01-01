'use client'

// What the disclosures of the Storage page hold. One chunk, loaded when the first of them is opened.

import React from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { formatBytes, formatInt } from '@/lib/format'
import { hostsOpaqueVaults } from '@/features/vaults/opaque/model'
import { keepText } from '@/models/trash'
import { Detail, Fact, Status } from '@/features/health/components'
import { detailPoll } from '@/features/health/hooks'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { bool, bytes, int, list, num, seconds, text, type Raw } from '@/features/health/read'

const right = { className: 'text-right whitespace-nowrap', headerClassName: 'text-right' }
const muted = (value: React.ReactNode) => <span className="text-fg-faint">{value}</span>
const place = (v: Raw) => (text(v.type) === 's3' ? 'Bucket' : text(v.type) === 'local' ? 'This server' : (text(v.type) ?? 'Unknown'))

const VaultName = ({ vault }: { vault: Raw }) => {
  const opens = useVaultLinks(true)
  const name = text(vault.vault_name) ?? `Vault ${vault.vault_id}`
  if (!opens(Number(vault.vault_id))) return <span className="font-medium break-words text-fg">{name}</span>
  return (
    <Link href={`/vaults/${vault.vault_id}`} className="font-medium break-words text-fg hover:text-accent-text">
      {name}
    </Link>
  )
}

const vaultColumns: Column<Raw>[] = [
  {
    key: 'name',
    header: 'Vault',
    cell: v => (
      <>
        <VaultName vault={v} />
        <span className="block text-xs text-fg-subtle sm:hidden">{place(v)}</span>
      </>
    ),
    sortValue: v => text(v.vault_name),
  },
  { key: 'type', header: 'Kept in', cell: v => <span className="text-fg-muted">{place(v)}</span>, sortValue: v => text(v.type), hideBelow: 'sm' },
  { key: 'status', header: 'State', cell: v => <Status value={text(v.backend_status)} word={bool(v.active) === false ? 'Turned off' : undefined} /> },
  { key: 'size', header: 'Stored', cell: v => <span className="tabular">{bytes(v.vault_size_bytes) ?? muted('—')}</span>, sortValue: v => num(v.vault_size_bytes), ...right },
  {
    key: 'quota',
    header: 'Limit',
    cell: v => <span className="tabular">{num(v.quota_bytes) === 0 ? muted('none') : (bytes(v.quota_bytes) ?? muted('—'))}</span>,
    hideBelow: 'md',
    ...right,
  },
  {
    key: 'free',
    header: 'Free',
    cell: v => (
      <span className="tabular">
        {bytes(v.free_space_bytes) ?? muted('—')}
        {bool(v.min_free_space_ok) === false ? (
          <span className="ml-1.5 inline-flex items-center gap-1 text-warn">
            <StatusIcon tone="warn" />
            too little
          </span>
        ) : null}
      </span>
    ),
    sortValue: v => num(v.free_space_bytes),
    hideBelow: 'md',
    ...right,
  },
  { key: 'bucket', header: 'Bucket', cell: v => (text(v.bucket) ? <span className="font-mono text-xs break-all">{text(v.bucket)}</span> : muted('—')), hideBelow: 'lg' },
  {
    key: 'enc',
    header: 'Encrypted there',
    cell: v => (text(v.type) === 's3' ? <Fact value={bool(v.upstream_encryption_enabled)} yes="Yes" no="No" neutral /> : muted('—')),
    hideBelow: 'xl',
  },
]

export const Vaults = () => (
  <Detail query={useWs('stats.system.storage', null, detailPoll)}>
    {stats => (
      <>
        <DataTable rows={list(stats.vaults)} columns={vaultColumns} rowKey={v => String(v.vault_id)} empty="No vault yet." />
        {/* Opaque vaults (#553) belong to other servers: no row above, but their ciphertext takes space here. */}
        {hostsOpaqueVaults(stats.opaque_vault_count) ? (
          <p className="mt-3 text-sm text-fg-muted">
            This server also keeps {int(stats.opaque_vault_count)} {num(stats.opaque_vault_count) === 1 ? 'vault' : 'vaults'} for others, as ciphertext it can’t read
            {bytes(stats.opaque_storage_bytes) ? `: ${bytes(stats.opaque_storage_bytes)}` : ''}.
          </p>
        ) : null}
      </>
    )}
  </Detail>
)

interface Kept {
  key: string
  label: string
  items: string | null
  overdue: string | null
  policy: string | null
  // null: not measured; '' where nothing says it.
  oldest: string | null
}

const orDash = (v: string | null) => (v === null || v === '' ? muted('—') : v)
const keptColumns: Column<Kept>[] = [
  {
    key: 'label',
    header: 'What',
    cell: r => (
      <>
        <span className="font-medium text-fg">{r.label}</span>
        <span className="block text-xs text-fg-subtle sm:hidden">{r.policy ? `for ${r.policy}` : null}</span>
      </>
    ),
  },
  { key: 'items', header: 'Kept', cell: r => <span className="tabular">{orDash(r.items)}</span>, className: 'text-right', headerClassName: 'text-right' },
  { key: 'overdue', header: 'Past its time', cell: r => <span className="tabular">{orDash(r.overdue)}</span>, className: 'text-right', headerClassName: 'text-right' },
  { key: 'policy', header: 'Kept for', cell: r => <span className="text-fg-muted">{orDash(r.policy)}</span>, hideBelow: 'sm' },
  { key: 'oldest', header: 'Oldest', cell: r => <span className="tabular">{orDash(r.oldest)}</span>, hideBelow: 'md', ...right },
]

const days = (v: unknown) => (num(v) === null ? null : `${formatInt(v)} days`)
const sized = (count: unknown, size: unknown) => (num(count) === null ? null : `${formatInt(count)}${num(count) && num(size) !== null ? `, ${formatBytes(size)}` : ''}`)
const oldest = (count: unknown, age: unknown) => (num(count) === 0 ? '' : seconds(age))

export const Cleanup = () => (
  <Detail query={useWs('stats.system.retention', null, detailPoll)}>
    {stats => (
      <DataTable
        rowKey={r => r.key}
        columns={keptColumns}
        rows={[
          {
            key: 'trash',
            label: 'Trash',
            items: sized(stats.trashed_files_count, stats.trashed_bytes_total),
            overdue: sized(stats.trashed_files_past_retention_count, stats.trashed_bytes_past_retention),
            policy: num(stats.trash_keep_seconds) === null ? null : keepText(Number(stats.trash_keep_seconds)),
            oldest: oldest(stats.trashed_files_count, stats.oldest_trashed_age_seconds),
          },
          {
            key: 'sync',
            label: 'Sync history',
            items: int(stats.sync_events_total),
            overdue: int(stats.sync_events_past_retention_count),
            policy: days(stats.sync_event_retention_days) && `${days(stats.sync_event_retention_days)}${num(stats.sync_event_max_entries) ? `, at most ${formatInt(stats.sync_event_max_entries)} that succeeded` : ''}`,
            oldest: '',
          },
          {
            key: 'audit',
            label: 'Audit trail',
            items: int(stats.audit_log_entries_total),
            overdue: int(stats.audit_log_entries_past_retention_count),
            policy: days(stats.audit_log_retention_days),
            oldest: oldest(stats.audit_log_entries_total, stats.oldest_audit_log_age_seconds),
          },
          {
            key: 'share',
            label: 'Share visits',
            items: int(stats.share_access_events_total),
            overdue: '',
            policy: null,
            oldest: oldest(stats.share_access_events_total, stats.oldest_share_access_event_age_seconds),
          },
          {
            key: 'cache',
            label: 'Cached files',
            items: sized(stats.cache_entries_total, stats.cache_bytes_total),
            overdue: int(stats.cache_entries_expired),
            policy: days(stats.cache_expiry_days) && `${days(stats.cache_expiry_days)}${num(stats.cache_max_size_bytes) ? `, at most ${formatBytes(stats.cache_max_size_bytes)}` : ''}`,
            oldest: '',
          },
        ]}
      />
    )}
  </Detail>
)
