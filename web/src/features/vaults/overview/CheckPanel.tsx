'use client'

// One row of a vault's page, beside it: its last day, why it is what it is, what to try and where, and every figure there is. A chunk
// of its own.

import React from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { StatusChip } from '@/components/ui/StatusChip'
import { ArrowRightIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime, formatDuration, formatInt, formatMoney, formatRelative, titleCase } from '@/lib/format'
import { plainError } from '@/lib/plainError'
import type { Origin } from '@/features/health/beside'
import { failureOf } from '@/features/health/failure'
import { FailureSaid } from '@/features/health/FailureSaid'
import { LATER_COPY } from '@/features/health/findings/laterCopy'
import { momentText } from '@/features/health/findings/when'
import { SideHeading, SidePanel } from '@/features/health/overview/SidePanel'
import { Readings as List, type Reading as Item } from '@/features/health/Readings'
import { DAY_SECONDS } from '@/features/health/trends/series'
import { hasSeveralBuckets } from '@/models/vaultBuckets'
import { keepText } from '@/models/trash'
import { realTimestamp, type VaultDetail } from '@/features/vaults/model'
import { CHECK_NAME, CHECK_TREND, type Place, type Readings, type VaultCheckId, type VaultCheckRow } from '@/features/vaults/overview/checks'
import type { VaultState } from '@/features/vaults/overview/useReadings'
import { VaultChart } from '@/features/vaults/overview/VaultChart'

const VaultTrashFigure = dynamic(() => import('@/features/trash/VaultTrashFigure'), { ssr: false, loading: () => <div aria-hidden className="skeleton h-28 rounded-control" /> })
const BucketSyncList = dynamic(() => import('@/features/vaults/buckets/BucketSyncList'), { ssr: false })

type N = number | null | undefined
const count = (n: N) => (typeof n === 'number' ? formatInt(n) : null)
const bytes = (n: N) => (typeof n === 'number' ? formatBytes(n) : null)
const ago = (v: number | string | null | undefined) => (realTimestamp(v) === null ? null : formatRelative(v))
const at = (v: number | string | null | undefined) => (realTimestamp(v) === null ? null : formatDateTime(v))
const some = (n: N, words: string) => (n ? `${formatInt(n)} ${words}` : null)
const notes = (...parts: (string | null | undefined | false)[]) => parts.filter(Boolean).join(', ') || null

const Section = ({ title, items, children }: { title: string; items?: Item[]; children?: React.ReactNode }) => (
  <section>
    <SideHeading>{title}</SideHeading>
    {items ? <List className="sm:grid-cols-1 xl:grid-cols-1" items={items} /> : null}
    {children}
  </section>
)

// Recent things, a line each.
const Lines = ({ items }: { items: { key: string; main: React.ReactNode; sub?: React.ReactNode; meta?: React.ReactNode }[] }) => (
  <ul className="divide-y divide-line border-y border-line text-sm">
    {items.map(({ key, main, sub, meta }) => (
      <li key={key} className="flex items-baseline justify-between gap-3 py-2">
        <div className="min-w-0">
          <div className="break-words text-fg">{main}</div>
          {sub ? <span className="block text-xs break-words text-fg-subtle">{sub}</span> : null}
        </div>
        {meta ? <span className="shrink-0 text-xs text-fg-subtle tabular">{meta}</span> : null}
      </li>
    ))}
  </ul>
)

interface Details {
  vault: VaultDetail
  readings: Readings
}

const Sync = ({ vault, readings: { sync } }: Details) => {
  const s = sync.data
  if (!s) return null
  return (
    <>
      <Section
        title="Syncs"
        items={[
          { label: 'Now', value: s.current_state ? titleCase(s.current_state) : null },
          { label: 'Last success', value: ago(s.last_success_at), note: at(s.last_success_at) },
          { label: 'Interval', value: typeof s.sync_interval_seconds === 'number' ? formatDuration(s.sync_interval_seconds) : null, note: s.sync_enabled === false ? 'sync is off' : null },
          { label: 'Failed runs in 24 hours', value: count(s.error_count_24h), note: s.error_count_7d == null ? null : `${formatInt(s.error_count_7d)} in 7 days` },
          { label: 'Failed operations in 24 hours', value: count(s.failed_ops_24h), note: s.retry_count_24h == null ? null : `${formatInt(s.retry_count_24h)} ${s.retry_count_24h === 1 ? 'retry' : 'retries'}` },
          { label: 'Open conflicts', value: count(s.conflict_count_open) },
          ...(vault.type === 's3' ? [{ label: 'Sent in 24 hours', value: bytes(s.bytes_up_24h) }, { label: 'Received in 24 hours', value: bytes(s.bytes_down_24h) }] : []),
        ]}
      />
      {hasSeveralBuckets(vault) ? <BucketSyncList vaultId={vault.id} /> : null}
    </>
  )
}

const TOP = 5
const COLOURS = ['bg-accent', 'bg-violet', 'bg-pink', 'bg-accent/50', 'bg-violet/50', 'bg-fg-faint']

// What kinds of files take the space, as shares of one bar with their names and sizes below.
const FileTypes = ({ sizes }: { sizes: Record<string, number> }) => {
  const all = Object.entries(sizes).filter(([, size]) => size > 0).sort((a, b) => b[1] - a[1])
  if (!all.length) return null
  const rest = all.slice(TOP).reduce((sum, [, size]) => sum + size, 0)
  const parts = [...all.slice(0, TOP).map(([ext, size]) => ({ name: ext ? `.${ext}` : 'no extension', size })), ...(rest ? [{ name: 'other', size: rest }] : [])]
  return (
    <Section title="Space by file type">
      <div aria-hidden className="flex h-2 gap-px overflow-hidden rounded-full">
        {parts.map((p, i) => (
          <span key={p.name} className={cn('animate-uncover', COLOURS[i])} style={{ flex: `${p.size} 0 2px` }} />
        ))}
      </div>
      <ul className="mt-2.5 flex flex-wrap gap-x-5 gap-y-1 text-sm">
        {parts.map((p, i) => (
          <li key={p.name} className="flex items-center gap-1.5">
            <span aria-hidden className={cn('size-2 rounded-full', COLOURS[i])} />
            <span className="text-fg-muted">{p.name}</span>
            <span className="text-fg tabular">{formatBytes(p.size)}</span>
          </li>
        ))}
      </ul>
    </Section>
  )
}

const Storage = ({ vault, readings: { base, storage, retention } }: Details) => {
  const c = base.data?.capacity
  const b = storage.data
  const r = retention.data
  const cached = c?.cache_size ?? b?.cache_size_bytes
  return (
    <>
      {c || b ? (
        <Section
          title="Space"
          items={[
            { label: 'Stored', value: bytes(c?.logical_size), note: vault.quota > 0 ? `quota ${formatBytes(vault.quota)}` : 'no quota' },
            { label: 'On disk', value: bytes(b?.vault_size_bytes ?? c?.physical_size) },
            { label: 'Cache', value: bytes(cached) },
            { label: 'Free', value: bytes(b?.free_space_bytes ?? c?.free_space), note: b?.min_free_space_ok === false ? 'below the minimum' : null },
            ...(c
              ? [
                  { label: 'Files', value: count(c.file_count) },
                  { label: 'Folders', value: count(c.directory_count) },
                  { label: 'Average file', value: bytes(c.average_file_size) },
                  { label: 'Largest file', value: bytes(c.largest_file_size) },
                ]
              : []),
          ]}
        />
      ) : null}
      {c?.top_file_extensions ? <FileTypes sizes={c.top_file_extensions} /> : null}
      {b && vault.type === 's3' ? (
        <Section
          title="Its bucket"
          items={[
            { label: 'Latency', value: b.provider_latency_avg_ms == null ? null : `${formatInt(b.provider_latency_avg_ms)} ms`, note: b.provider_latency_max_ms == null ? null : `at most ${formatInt(b.provider_latency_max_ms)} ms` },
            { label: 'Errors', value: count(b.provider_errors_total), note: b.provider_ops_total == null ? null : `of ${formatInt(b.provider_ops_total)} requests` },
            { label: 'Last success', value: ago(b.last_provider_success_at) },
          ]}
        />
      ) : null}
      {b || r ? (
        <Section title="Trash">
          {b ? <VaultTrashFigure vault={vault} /> : null}
          {r ? (
            <List
              className="sm:grid-cols-1 xl:grid-cols-1"
              items={[
                ...(b ? [] : [{ label: 'In the trash', value: some(r.trashed_files_count, 'files') ?? '0', note: bytes(r.trashed_bytes_total) }]),
                { label: 'Past its time', value: count(r.trashed_files_past_retention_count), note: typeof r.trash_keep_seconds === 'number' ? `kept for ${keepText(r.trash_keep_seconds)}` : null },
              ]}
            />
          ) : null}
        </Section>
      ) : null}
      {r ? (
        <Section
          title="Kept records"
          items={[
            { label: 'Cached files', value: count(r.cache_entries_total), note: some(r.cache_entries_expired, 'past their time') },
            { label: 'Size of the cached files', value: bytes(r.cache_bytes_total), note: r.cache_max_size_bytes ? `of at most ${formatBytes(r.cache_max_size_bytes)}` : null },
            { label: 'Sync history', value: count(r.sync_events_total), note: notes(r.sync_event_retention_days ? `kept ${formatInt(r.sync_event_retention_days)} days` : null, some(r.sync_events_past_retention_count, 'past their time')) },
            { label: 'Audit entries', value: count(r.audit_log_entries_total), note: notes(r.audit_log_retention_days ? `kept ${formatInt(r.audit_log_retention_days)} days` : null, some(r.audit_log_entries_past_retention_count, 'past their time')) },
          ]}
        />
      ) : null}
    </>
  )
}

const Activity = ({ readings: { activity, operations } }: Details) => {
  const a = activity.data
  const o = operations.data
  const kinds: [string, N, N][] = a ? [['Uploads', a.uploads_24h, a.uploads_7d], ['Deletes', a.deletes_24h, a.deletes_7d], ['Moves', a.moves_24h, a.moves_7d], ['Renames', a.renames_24h, a.renames_7d], ['Copies', a.copies_24h, a.copies_7d], ['Restores', a.restores_24h, a.restores_7d]] : []
  const errors = (o?.recent_operation_errors ?? []).slice(0, 4)
  const recent = (a?.recent_activity ?? []).slice(0, 5)
  const people = (a?.top_active_users ?? []).slice(0, 3)
  return (
    <>
      {errors.length ? (
        <Section title="What failed">
          <Lines
            items={errors.map((e, i) => {
              const failure = failureOf(e.failure)
              const line = e.error ? plainError(e.error) : titleCase(e.status ?? 'error')
              return {
                key: `${i}`,
                main: failure ? <FailureSaid failure={failure} line={line} /> : line,
                sub: [titleCase(e.operation ?? 'operation'), e.path ?? e.target].filter(Boolean).join(' · '),
                meta: realTimestamp(e.occurred_at) === null ? null : momentText(Number(e.occurred_at)),
              }
            })}
          />
        </Section>
      ) : null}
      {a ? (
        <Section
          title="Changes in 24 hours"
          items={[
            ...kinds.map(([label, day, week]) => ({ label, value: count(day), note: week == null ? null : `${formatInt(week)} in 7 days` })),
            { label: 'Added', value: bytes(a.bytes_added_24h) },
            { label: 'Removed', value: bytes(a.bytes_removed_24h) },
          ]}
        />
      ) : null}
      {recent.length ? (
        <Section title="Most recent">
          <Lines items={recent.map((e, i) => ({ key: `${i}`, main: <span className="font-mono text-xs">{e.path || '/'}</span>, sub: [titleCase(e.action ?? 'change'), e.user_name].filter(Boolean).join(' · '), meta: ago(e.occurred_at) }))} />
        </Section>
      ) : null}
      {people.length ? (
        <Section title="Most active">
          <Lines items={people.map((u, i) => ({ key: `${u.user_id ?? i}`, main: u.user_name ?? (u.user_id != null ? `User #${u.user_id}` : 'Unknown'), meta: `${formatInt(u.count)} ${u.count === 1 ? 'change' : 'changes'}` }))} />
        </Section>
      ) : null}
      {o ? (
        <Section
          title="Operations"
          items={[
            { label: 'Waiting', value: count(o.pending_operations), note: o.oldest_pending_operation_age_seconds == null ? null : `oldest ${formatDuration(o.oldest_pending_operation_age_seconds)}` },
            { label: 'In progress', value: count(o.in_progress_operations) },
            { label: 'Stalled', value: count(o.stalled_operations) },
            { label: 'Failed in 24 hours', value: count(o.failed_operations_24h), note: some(o.cancelled_operations_24h, 'cancelled') },
            { label: 'Uploads through share links', value: count(o.active_share_uploads), note: notes(some(o.stalled_share_uploads, 'stalled'), o.upload_bytes_expected_active ? `${formatBytes(o.upload_bytes_received_active)} of ${formatBytes(o.upload_bytes_expected_active)}` : null) },
          ]}
        />
      ) : null}
    </>
  )
}

const MODE: Record<string, string> = { off: 'Off', local_snapshots: 'Local snapshots', provider_versioning: 'Versions in the bucket' }

const Protection = ({ readings: { security, backup, recovery } }: Details) => {
  const s = security.data
  const b = backup.data
  const r = recovery.data
  return (
    <>
      {s ? (
        <>
          <Section
            title="Encryption"
            items={[
              { label: 'Files', value: s.encryption_status ? titleCase(s.encryption_status) : null },
              { label: 'Key version', value: s.current_key_version == null ? null : `v${s.current_key_version}`, note: s.key_age_days == null ? null : `${formatInt(s.key_age_days)} ${s.key_age_days === 1 ? 'day' : 'days'} old` },
              { label: 'Files on the current key', value: count(s.files_current_key_version), note: some(s.files_legacy_key_version, 'on older keys') },
              { label: 'Integrity', value: s.integrity_check_status && s.integrity_check_status !== 'not_available' ? titleCase(s.integrity_check_status) : null, note: ago(s.last_integrity_check_at) },
            ]}
          />
          <Section
            title="Refused requests"
            items={[
              { label: 'Denied in 24 hours', value: count(s.unauthorized_access_attempts_24h), note: ago(s.last_denied_access_at) && `last ${ago(s.last_denied_access_at)}` },
              { label: 'Throttled in 24 hours', value: count(s.rate_limited_attempts_24h) },
            ]}>
            {s.last_denied_access_reason ? <p className="mt-2 text-sm break-words text-fg-muted">The last refusal: {s.last_denied_access_reason}</p> : null}
          </Section>
        </>
      ) : null}
      {r || b ? (
        <Section
          title="Recovery"
          items={[
            ...(r ? [{ label: 'Earlier versions', value: MODE[r.mode] ?? titleCase(r.mode) }] : []),
            ...(b
              ? b.backup_policy_present === false
                ? [{ label: 'Scheduled backup', value: 'Not set up' }]
                : [
                    { label: 'Scheduled backup', value: b.backup_status ? titleCase(b.backup_status) : null, note: b.backup_enabled === false ? 'switched off' : null },
                    { label: 'Interval', value: b.backup_interval_seconds ? formatDuration(b.backup_interval_seconds) : null },
                    { label: 'Last backup', value: ago(b.last_backup_at) },
                    { label: 'Next due', value: at(b.next_expected_backup_at) },
                    { label: 'Missed', value: count(b.missed_backup_count_estimate) },
                  ]
              : []),
          ]}
        />
      ) : null}
    </>
  )
}

const Shares = ({ readings: { shares } }: Details) => {
  const s = shares.data
  if (!s) return null
  const top = (s.top_links_by_access ?? []).slice(0, 3)
  return (
    <>
      <Section
        title="Links"
        items={[
          { label: 'Active', value: count(s.active_links), note: some(s.links_created_24h, 'new today') },
          { label: 'Public', value: count(s.public_links) },
          { label: 'With a verified e-mail', value: count(s.email_validated_links) },
          { label: 'Downloads in 24 hours', value: count(s.downloads_24h) },
          { label: 'Uploads in 24 hours', value: count(s.uploads_24h) },
          { label: 'Denied in 24 hours', value: count(s.denied_attempts_24h), note: notes(some(s.failed_attempts_24h, 'failed'), some(s.rate_limited_attempts_24h, 'throttled')) },
        ]}
      />
      {top.length ? (
        <Section title="Most opened">
          <Lines items={top.map((l, i) => ({ key: l.share_id ?? `${i}`, main: l.label || l.root_path || 'Link', sub: l.root_path, meta: `${formatInt(l.access_count)} ${l.access_count === 1 ? 'visit' : 'visits'}` }))} />
        </Section>
      ) : null}
    </>
  )
}

const Cost = ({ readings: { pricing } }: Details) => {
  const p = pricing.data
  if (!p) return null
  const money = (v: string | number | null | undefined) => (v == null ? null : formatMoney(v, p.currency || 'USD'))
  return (
    <Section
      title="This month"
      items={[
        { label: 'Spent', value: money(p.current_monthly_spend) },
        { label: 'Projected', value: money(p.projected_monthly_spend) },
        { label: 'Budgets', value: count(p.active_policies) },
        { label: 'Warnings', value: count(p.warning_notifications), note: some(p.unacknowledged_notifications, 'not acknowledged') },
        { label: 'Critical alerts', value: count(p.critical_notifications) },
        { label: 'Blocked syncs in 24 hours', value: count(p.blocked_syncs_24h), note: some(p.pending_overrides, 'overrides wait') },
      ]}
    />
  )
}

const DETAILS: Record<VaultCheckId, React.ComponentType<Details>> = { sync: Sync, storage: Storage, activity: Activity, protection: Protection, shares: Shares, cost: Cost }

const PLACE: Record<VaultCheckId, (id: number) => Place> = {
  sync: id => ({ label: 'Sync and its runs', href: `/vaults/${id}/sync` }),
  storage: id => ({ label: 'Vault settings', href: `/vaults/${id}/settings` }),
  activity: id => ({ label: 'Open files', href: `/files/${id}` }),
  protection: id => ({ label: 'Recovery settings', href: `/vaults/${id}/settings#recovery` }),
  shares: id => ({ label: 'Manage links', href: `/vaults/${id}/shares` }),
  cost: id => ({ label: 'Cost control', href: `/cost?vault=${id}` }),
}

export default function CheckPanel({ vault, row, state, origin, onClose }: { vault: VaultDetail; row: VaultCheckRow; state: VaultState; origin: Origin | null; onClose: () => void }) {
  const More = DETAILS[row.id]
  const day = state.trends.data
  const key = CHECK_TREND[row.id]
  const trend = key && (row.id !== 'sync' || vault.type === 's3') ? day?.series.get(key) : undefined
  // The first reason is the row's own sentence already.
  const why = row.reasons.filter(r => r.text !== row.fact)
  const advice = row.reasons.flatMap(r => r.advice ?? [])
  // One button per place, the reasons' own first. Who may not read the runs isn't sent to them.
  const places = [...row.reasons.flatMap(r => r.place ?? []), ...(row.id === 'sync' && state.readings.sync.state === 'hidden' ? [] : [PLACE[row.id](vault.id)])].filter((p, i, all) => all.findIndex(q => q.href === p.href) === i)
  return (
    <SidePanel
      what={vault.name}
      title={CHECK_NAME[row.id]}
      chip={<StatusChip key={row.state} state={row.state} />}
      lead={
        <>
          <p className="mt-1.5 text-sm break-words text-fg-muted">{row.fact}</p>
          {row.figure ? <p className="mt-1 text-xs text-fg-subtle tabular">{row.figure}</p> : null}
        </>
      }
      origin={origin}
      onClose={onClose}
      data-testid="vault-check-panel"
      data-check={row.id}
      footer={
        places.length ? <div className="flex flex-col gap-1.5 [&>*]:justify-between">
          {places.map(place => (
            <Button key={place.href} size="sm" asChild>
              <Link href={place.href}>
                {place.label}
                <ArrowRightIcon aria-hidden />
              </Link>
            </Button>
          ))}
        </div> : null
      }>
      {why.length ? (
        <Section title="Why">
          <ul className="list-disc space-y-1 pl-4 text-sm break-words text-fg-muted marker:text-fg-faint">
            {why.map(r => (
              <li key={r.text}>{r.text}</li>
            ))}
          </ul>
        </Section>
      ) : null}
      {advice.length ? (
        <Section title={LATER_COPY.whatYouCanDo}>
          <ul className="list-disc space-y-1 pl-4 text-sm break-words text-fg-muted marker:text-fg-faint">
            {advice.map(line => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </Section>
      ) : null}
      {trend && day && trend.points.length ? (
        <figure className="rounded-card border border-line px-3 pt-3 pb-1.5" data-testid="vault-check-chart">
          <figcaption className="mb-1.5 flex items-baseline justify-between gap-3 text-xs text-fg-subtle">
            <span className="min-w-0 truncate text-sm font-medium text-fg">{trend.label}</span>
            <span className="shrink-0">{LATER_COPY.lastDay}</span>
          </figcaption>
          <VaultChart trend={trend} span={[day.until - DAY_SECONDS, day.until]} words="last 24 hours" />
        </figure>
      ) : key && state.trends.isPending ? (
        <div aria-hidden className="skeleton h-[202px] rounded-card" />
      ) : null}
      <More vault={vault} readings={state.readings} />
    </SidePanel>
  )
}
