'use client'

import React, { useEffect, useMemo } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { FormProvider, useForm } from 'react-hook-form'
import { useWs, useWsMutation } from '@/lib/query'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { EmptyState, InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { SaveButton } from '@/components/ui/SaveButton'
import { HardDriveIcon, SackDollarIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime, formatDuration, formatInt, formatMoney, formatRelative, titleCase } from '@/lib/format'
import { useUnreachable } from '@/components/shell/ConnectionIndicator'
import { isAway, isWsError } from '@/lib/ws/errors'
import { STATS_POLL_MS, useCurrentVault } from '@/features/vaults/VaultShell'
import { realTimestamp } from '@/features/vaults/model'
import { useHeaderSettled } from '@/features/vaults/overview/settled'
import { useQuiet } from '@/features/vaults/sync/quiet'
import { syncFormDefaults, syncPayload, type SyncFormValues } from '@/features/vaults/syncPolicy'
import { Metric, MetricGrid, StatusBadge } from '@/features/vaults/overview/blocks'
import type { PricingStats, SyncHealthStats } from '@/features/vaults/overview/types'
import { hasSeveralBuckets } from '@/models/vaultBuckets'

// What always stands above the form holds its place while it loads: the form isn't pushed down under somebody's pointer.
// The form's values are syncFormDefaults, so submitting before these load is safe.
const load = {
  fields: () => import('@/features/vaults/sync/SyncPolicyFields'),
  buckets: () => import('@/features/vaults/buckets/BucketSyncList'),
  progress: () => import('@/features/vaults/progress/SyncProgress'),
  copies: () => import('@/features/vaults/progress/Copies'),
  outside: () => import('@/features/outside/OutsideChanges'),
  hybrid: () => import('@/features/vaults/sync/MakeHybrid'),
  bucket: () => import('@/features/vaults/sync/BucketStatus'),
  runs: () => import('@/features/vaults/sync/runs/RunStrip'),
  reasons: () => import('@/features/vaults/sync/StatusReasons'),
  cost: () => import('@/features/recovery/RecoveryCostPanel'),
}
const SyncPolicyFields = dynamic(() => load.fields().then(m => m.SyncPolicyFields), { ssr: false })
const RequestGuardrailFields = dynamic(() => load.fields().then(m => m.RequestGuardrailFields), { ssr: false })
const BucketSyncList = dynamic(load.buckets, { ssr: false })
const SyncProgress = dynamic(load.progress, { ssr: false })
const Copies = dynamic(load.copies, { ssr: false, loading: () => <div className="skeleton h-50" /> })
const OutsideChanges = dynamic(() => load.outside().then(m => m.OutsideChanges), { ssr: false })
const MakeHybrid = dynamic(load.hybrid, { ssr: false, loading: () => <div className="skeleton h-36" /> })
const BucketStatus = dynamic(load.bucket, { ssr: false })
const RunStrip = dynamic(load.runs, { ssr: false, loading: () => <div className="skeleton h-74" /> })
const StatusReasons = dynamic(load.reasons, { ssr: false })
const RecoveryCostPanel = dynamic(load.cost, { ssr: false })

// Whether the bucket holds the files under their own names.
const isReadable = (vault: { storage_layout?: string }) => vault.storage_layout !== undefined && vault.storage_layout !== 'opaque_v1'

const COLUMNS = 'grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]'

const Places = () => (
  <div aria-hidden className={COLUMNS} data-testid="sync-places">
    <div className="min-w-0 space-y-4">
      {['h-74', 'h-36', 'h-80'].map(h => (
        <div key={h} className={`skeleton rounded-card ${h}`} />
      ))}
    </div>
    <div className="min-w-0 space-y-4">
      {['h-56', 'h-64'].map(h => (
        <div key={h} className={`skeleton rounded-card ${h}`} />
      ))}
    </div>
  </div>
)

// Its panels ask for a dozen things, and what each says decides how high it is, or whether it is there at all. They do so out of
// sight, and stand there together.
export const VaultSync = () => {
  const vault = useCurrentVault()
  const settled = useHeaderSettled(vault)
  const quiet = useQuiet(() => Promise.all(vault.type === 's3' ? Object.values(load).map(get => get()) : [load.runs(), load.reasons()]))
  return (
    <>
      {settled && !quiet ? <Places /> : null}
      {/* Out of sight, but laid out: what opens and closes in there needs to know how high it is. */}
      <div className={settled && quiet ? undefined : 'invisible h-0 overflow-hidden'} aria-busy={!quiet}>
        <Panels />
      </div>
    </>
  )
}

const Panels = () => {
  const vault = useCurrentVault()
  return (
    <div className={COLUMNS}>
      <div className="min-w-0 space-y-4">
        {vault.type === 's3' ? (
          <>
            <OutsideChanges vaultId={vault.id} />
            <BucketStatus vault={vault} readable={isReadable(vault)} />
            {/* Both show nothing on a server without the sync.progress capability. */}
            <SyncProgress vaultId={vault.id} />
            <Copies vaultId={vault.id} />
            <RunStrip vault={vault} />
            {vault.storage_layout === 'opaque_v1' && vault.sync && vault.sync.strategy !== 'hybrid' ?
              <MakeHybrid vault={vault} />
            : null}
            <SyncPolicyForm />
            {/* The cost of keeping versions in the bucket: that works with one bucket only. */}
            {hasSeveralBuckets(vault) ? null : <RecoveryCostPanel vaultId={vault.id} />}
          </>
        ) : (
          <>
            <div className="panel">
              <EmptyState
                icon={HardDriveIcon}
                title="Local vaults don’t sync to a bucket"
                description="Sync policy and S3 request guardrails apply to S3 vaults. This vault stores its files on this server."
              />
            </div>
            {/* It has runs all the same: they look after its files here. */}
            <RunStrip vault={vault} />
          </>
        )}
      </div>
      <div className="min-w-0 space-y-4">
        <SyncStatus />
        <CostSummary />
      </div>
    </div>
  )
}

const SyncPolicyForm = () => {
  const vault = useCurrentVault()
  const defaults = useMemo(() => ({ sync: syncFormDefaults(vault.sync) }), [vault.sync])
  const form = useForm<{ sync: SyncFormValues }>({ defaultValues: defaults })
  const { reset, handleSubmit, formState } = form
  const several = hasSeveralBuckets(vault)

  // A refetch of the vault (after a save, or another admin's change) resets an untouched form to the server's values.
  useEffect(() => {
    if (!formState.isDirty) reset(defaults)
  }, [defaults, formState.isDirty, reset])

  const save = useWsMutation('storage.vault.update', {
    toPayload: (values: { sync: SyncFormValues }) => ({ id: vault.id, sync: syncPayload(values.sync, isReadable(vault)) }),
    invalidates: ['storage.vault.get', 'stats.vault.sync'],
    onSuccess: () => {
      notify.success('Sync settings saved')
    },
  })

  const saveError = save.error && !isWsError(save.error, 'needs_confirmation') ? save.error : null

  return (
    <FormProvider {...form}>
      <form
        className="space-y-4"
        onSubmit={handleSubmit(async values => {
          try {
            await save.mutateAsync(values)
            reset(values)
          } catch {
            // Rendered below.
          }
        })}>
        <Panel
          title="Sync policy"
          description={several ? 'How this vault and its buckets stay in step. The same for each bucket.' : 'How this vault and its bucket stay in step.'}>
          <SyncPolicyFields hybrid={vault.sync?.strategy === 'hybrid'} readable={isReadable(vault)} />
        </Panel>
        <Panel title="Request guardrails" description="Per-run S3 request limits. A run that would go over stops and says so.">
          <RequestGuardrailFields />
        </Panel>
        <InlineError error={saveError} />
        <div className="flex items-center justify-end gap-2">
          {formState.isDirty ? <span className="mr-auto text-xs text-fg-subtle">Unsaved changes</span> : null}
          <Button variant="ghost" disabled={!formState.isDirty || save.isPending} onClick={() => reset(defaults)}>
            Discard
          </Button>
          <SaveButton type="submit" variant="primary" dirty={formState.isDirty} loading={save.isPending}>
            Save sync settings
          </SaveButton>
        </div>
      </form>
    </FormProvider>
  )
}

const SyncStatus = () => {
  const vault = useCurrentVault()
  const sync = useWs('stats.vault.sync', { vault_id: vault.id }, {
    refetchInterval: STATS_POLL_MS,
    retry: false,
    select: d => d.stats as unknown as SyncHealthStats,
  })
  const away = useUnreachable() || isAway(sync.error)
  return (
    <Panel title="Sync status" actions={sync.data ? <StatusBadge status={sync.data.overall_status} since={away ? sync.dataUpdatedAt : null} /> : null}>
      {sync.isPending ? (
        <div className="skeleton h-24" />
      ) : !sync.data || (sync.error && !isAway(sync.error)) ? (
        <p className="text-sm text-fg-subtle">{isWsError(sync.error, 'denied') ? 'Your role can’t read sync status for this vault.' : 'Sync status is not available.'}</p>
      ) : (
        <MetricGrid className="sm:grid-cols-2">
          <Metric label="State" value={away ? 'Unknown' : sync.data.current_state ? titleCase(sync.data.current_state) : null} />
          <Metric label="Interval" value={typeof sync.data.sync_interval_seconds === 'number' ? formatDuration(sync.data.sync_interval_seconds) : null} />
          <Metric
            label="Last success"
            relative
            value={realTimestamp(sync.data.last_success_at) ? formatRelative(sync.data.last_success_at) : null}
            hint={realTimestamp(sync.data.last_success_at) ? formatDateTime(sync.data.last_success_at) : undefined}
          />
          <Metric label="Failed runs" value={sync.data.error_count_24h != null ? formatInt(sync.data.error_count_24h) : null} hint="24 h" />
        </MetricGrid>
      )}
      {sync.data ? <StatusReasons stats={sync.data} /> : null}
      {hasSeveralBuckets(vault) ? (
        <div className="mt-5">
          <BucketSyncList vaultId={vault.id} />
        </div>
      ) : null}
    </Panel>
  )
}

interface PolicyRow {
  id?: number | null
  scope?: string
  mode?: string
  currency?: string
  max_run_cost?: string | null
  max_daily_cost?: string | null
  max_monthly_cost?: string | null
  is_active?: boolean
  provider_key?: string | null
  vault_id?: number | null
}

// What it takes to have everything on this server again, for a hybrid vault with something in the cloud only.
const FetchAll = ({ vaultId }: { vaultId: number }) => {
  const hybrid = useWs('fs.local.status', { vault_id: vaultId }, { retry: false, select: data => data.status.hybrid }).data
  if (!hybrid?.away.files) return null
  const { away, read_cost: cost, currency } = hybrid
  return (
    <p className="mt-4 text-sm text-fg-muted" data-testid="fetch-all">
      {formatInt(away.files)} {away.files === 1 ? 'file is' : 'files are'} in the cloud only ({formatBytes(away.bytes)}). Downloading all of it{' '}
      {cost === null ? 'has no known price' : Number(cost) > 0 ? `costs about ${formatMoney(cost, currency ?? 'USD')}` : 'is free of charge'}.
    </p>
  )
}

// A read-only summary of the price budget that applies to this vault. Editing lives at /cost.
const CostSummary = () => {
  const vault = useCurrentVault()
  const pricing = useWs('stats.vault.pricing', { vault_id: vault.id }, {
    refetchInterval: STATS_POLL_MS,
    retry: false,
    select: d => d.stats as unknown as PricingStats,
  })
  const policies = useWs('pricing.budget.policy.list', { vault_id: vault.id }, {
    retry: false,
    select: d => ((d as { policies?: PolicyRow[] }).policies ?? []).filter(p => p.is_active !== false),
  })
  const currency = pricing.data?.currency || 'USD'

  return (
    <Panel
      title="Cost"
      actions={
        <Button asChild size="sm" variant="ghost">
          <Link href={`/cost?vault=${vault.id}`}>
            <SackDollarIcon aria-hidden />
            Cost control
          </Link>
        </Button>
      }>
      {pricing.data ? (
        <MetricGrid className="sm:grid-cols-2">
          <Metric label="Spend this month" value={pricing.data.current_monthly_spend != null ? formatMoney(pricing.data.current_monthly_spend, currency) : null} />
          <Metric label="Projected" value={pricing.data.projected_monthly_spend != null ? formatMoney(pricing.data.projected_monthly_spend, currency) : null} />
          <Metric label="Blocked syncs 24h" value={pricing.data.blocked_syncs_24h != null ? formatInt(pricing.data.blocked_syncs_24h) : null} />
          <Metric label="Pending overrides" value={pricing.data.pending_overrides != null ? formatInt(pricing.data.pending_overrides) : null} />
        </MetricGrid>
      ) : pricing.isPending ? (
        <div className="skeleton h-16" />
      ) : (
        <p className="text-sm text-fg-subtle">Spend is not available{isWsError(pricing.error, 'denied') ? ' to your role' : ''}.</p>
      )}
      {vault.sync?.strategy === 'hybrid' ? <FetchAll vaultId={vault.id} /> : null}

      <h3 className="mt-5 mb-2 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">Budget policies</h3>
      {policies.isPending ? (
        <div className="skeleton h-10" />
      ) : policies.error ? (
        <p className="text-sm text-fg-subtle">{isWsError(policies.error, 'denied') ? 'Your role can’t read budget policies.' : 'Budget policies are not available.'}</p>
      ) : policies.data?.length ? (
        <ul className="divide-y divide-line/60 rounded-control border border-line">
          {policies.data.map((p, i) => (
            <li key={p.id ?? i} className="px-3 py-2 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="text-fg">{p.scope === 'vault' ? 'This vault' : p.scope === 'provider' ? `Provider ${p.provider_key ?? ''}` : titleCase(p.scope ?? 'policy')}</span>
                <Badge tone={p.mode === 'enforce' ? 'accent' : 'neutral'}>{titleCase(p.mode ?? 'report')}</Badge>
              </div>
              <div className="mt-0.5 text-xs text-fg-subtle tabular">
                {[
                  p.max_monthly_cost != null ? `${formatMoney(p.max_monthly_cost, p.currency || currency)}/month` : null,
                  p.max_daily_cost != null ? `${formatMoney(p.max_daily_cost, p.currency || currency)}/day` : null,
                  p.max_run_cost != null ? `${formatMoney(p.max_run_cost, p.currency || currency)}/run` : null,
                ]
                  .filter(Boolean)
                  .join(' · ') || 'No caps set'}
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-fg-subtle">
          No budget applies to this vault yet.{' '}
          <Link href={`/cost?vault=${vault.id}`} className="text-accent-text hover:underline">
            Set one
          </Link>
          .
        </p>
      )}
    </Panel>
  )
}
