'use client'

import React, { useMemo } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { PageHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { EmptyState, QueryState } from '@/components/ui/State'
import { PlusIcon, VaultIcon } from '@/components/ui/icons'
import { useCan } from '@/lib/permissions'
import { formatDate } from '@/lib/format'
import { severityTone } from '@/lib/tone'
import { useCredentials, useStorageOverview, useUserNames, useVaultList, VAULT_CREATE, VAULT_POLL_MS, VAULT_REMOVE, VAULT_VIEW } from '@/features/vaults/hooks'
import { providerLabel, vaultTypeLabel, type VaultRow } from '@/features/vaults/model'
import { bucketState, vaultBuckets } from '@/models/vaultBuckets'
import { StorageStatus, UsageCell, VaultGlyph, type BackendEntry } from '@/features/vaults/parts'
import { ReachedVaults } from '@/features/vaults/ReachedVaults'
import { SyncTrouble } from '@/features/vaults/SyncTrouble'
import { syncTrouble } from '@/features/vaults/troubles'
import { IdentityLockState } from '@/features/vaults/identity/IdentityLock'

// Pending and purged-with-key deletions (#162); only for accounts that may delete vaults.
const DeletedVaults = dynamic(() => import('@/features/vaults/DeletedVaults'), { ssr: false })
// Opaque vaults hosted here as ciphertext only (#553): read-outs for super admins; in no other list.
const HostedOpaqueVaults = dynamic(() => import('@/features/vaults/opaque/HostedOpaqueVaults'), { ssr: false })

export const VaultsPage = () => {
  // Read again as the storage figures are: whether syncs work changes by itself.
  const vaults = useVaultList(VAULT_POLL_MS)
  const canView = useCan(VAULT_VIEW) || Boolean(vaults.data?.length)
  const canCreate = useCan(VAULT_CREATE)
  const canRemove = useCan(VAULT_REMOVE)
  const isSuperAdmin = useCan({ superAdmin: true })
  const credentials = useCredentials()
  const { names } = useUserNames()
  const storage = useStorageOverview()

  const backend = useMemo(() => {
    const map = new Map<number, BackendEntry>()
    const rows = (storage.data?.stats as unknown as { vaults?: BackendEntry[] } | undefined)?.vaults ?? []
    for (const row of rows) map.set(row.vault_id, row)
    return map
  }, [storage.data])

  const columns: Column<VaultRow>[] = [
    {
      key: 'name',
      header: 'Name',
      sortValue: v => v.name.toLowerCase(),
      cell: v => (
        <span className="flex min-w-0 items-center gap-3">
          <VaultGlyph type={v.type} />
          <span className="min-w-0">
            <span className="flex min-w-0 items-center gap-2">
              <span className="truncate">{v.name}</span>
              <IdentityLockState check={v.identity_check} lockAction={false} />
            </span>
            {v.description ? <span className="block max-w-[28rem] truncate text-xs font-normal text-fg-subtle">{v.description}</span> : null}
          </span>
        </span>
      ),
    },
    {
      key: 'type',
      header: 'Storage',
      hideBelow: 'sm',
      sortValue: v => providerLabel(v, credentials.data),
      cell: v => (
        <span className="block py-1.5 text-fg-muted">
          {providerLabel(v, credentials.data)}
          {vaultBuckets(v).map(b => (
            <span key={`${b.api_key_id}:${b.bucket}`} className="block font-mono text-xs text-fg-subtle">
              {b.bucket}
              {b.state === 'active' ? null : <span className="font-sans"> · {bucketState(b).label.toLowerCase()}</span>}
            </span>
          ))}
        </span>
      ),
    },
    {
      key: 'owner',
      header: 'Owner',
      hideBelow: 'md',
      sortValue: v => names.get(v.owner_id) ?? '',
      cell: v => <OwnerName id={v.owner_id} name={names.get(v.owner_id)} />,
    },
    {
      key: 'usage',
      header: 'Usage',
      hideBelow: 'lg',
      sortValue: v => backend.get(v.id)?.vault_size_bytes ?? null,
      cell: v => <UsageCell used={backend.get(v.id)?.vault_size_bytes} quota={v.quota} />,
    },
    {
      key: 'status',
      header: 'Status',
      sortValue: v => (v.is_active ? (syncTrouble(v.sync_state)?.word ?? backend.get(v.id)?.backend_status ?? 'active') : 'inactive'),
      cell: v => {
        if (!v.is_active) return <Badge tone="neutral">Inactive</Badge>
        const status = backend.get(v.id)?.backend_status
        const trouble = syncTrouble(v.sync_state)
        // That its storage works is no news beside a sync that doesn't.
        const quiet = trouble && (!status || severityTone(status) === 'ok')
        return (
          <span className="flex flex-wrap gap-1.5">
            {trouble ? <SyncTrouble vaultId={v.id} trouble={trouble} /> : null}
            {quiet ? null
            : status ? <StorageStatus status={status} />
            : <Badge tone="neutral">Active</Badge>}
          </span>
        )
      },
    },
    {
      key: 'created',
      header: 'Created',
      hideBelow: 'xl',
      sortValue: v => v.created_at,
      cell: v => <span className="text-fg-subtle tabular">{formatDate(v.created_at)}</span>,
    },
  ]

  return (
    <>
      <PageHeader
        title="Vaults"
        description={
          canView ?
            'Where files live: a directory on this server, encrypted at rest, or an S3 bucket. Open one for its health, access, sharing and sync settings.'
          : 'The vaults you have access to, and whether their syncs work.'
        }
        actions={
          canCreate ? (
            <Button asChild variant="primary">
              <Link href="/vaults/new">
                <PlusIcon aria-hidden />
                New vault
              </Link>
            </Button>
          ) : null
        }
      />
      <QueryState query={vaults}>
        {rows =>
          rows.length ? (
            <DataTable
              rows={rows}
              columns={columns}
              rowKey={v => v.id}
              rowHref={v => `/vaults/${v.id}`}
              initialSort={{ key: 'name', dir: 'asc' }}
              filter={(v, q) =>
                [v.name, v.description, v.slug, ...vaultBuckets(v).map(b => b.bucket), vaultTypeLabel(v.type), names.get(v.owner_id)]
                  .filter(Boolean)
                  .some(text => String(text).toLowerCase().includes(q))
              }
              filterPlaceholder="Filter vaults…"
              toolbar={
                <span className="flex flex-wrap items-center gap-3">
                  <span className="text-xs text-fg-subtle tabular">{rows.length === 1 ? '1 vault' : `${rows.length} vaults`}</span>
                  {/* One identity check opens every protected vault of this sign-in: one lock state and "Lock now" for all. */}
                  <IdentityLockState check={rows.find(v => v.identity_check?.required)?.identity_check} />
                </span>
              }
            />
          ) : (
            // The server lists those one may view as an admin: a role can open others all the same.
            <ReachedVaults
              empty={
                <div className="panel">
                  <EmptyState
                    icon={VaultIcon}
                    title="No vaults yet"
                    description="A vault is where files live: a directory on this server, or an S3 bucket with an encrypted local cache."
                    action={
                      canCreate ? (
                        <Button asChild variant="primary">
                          <Link href="/vaults/new">
                            <PlusIcon aria-hidden />
                            New vault
                          </Link>
                        </Button>
                      ) : undefined
                    }
                  />
                </div>
              }
            />
          )
        }
      </QueryState>
      {canRemove ? <DeletedVaults /> : null}
      {isSuperAdmin ? <HostedOpaqueVaults /> : null}
    </>
  )
}

// The list payload only carries owner_id; names come from auth.users.list when this account may read it.
export const OwnerName = ({ id, name }: { id: number; name?: string }) => {
  if (!id) return <span className="text-fg-faint">No owner</span>
  if (!name) return <span className="text-fg-subtle tabular">User #{id}</span>
  return <span className="block max-w-[11rem] truncate text-fg-muted" title={name}>{name}</span>
}

export default VaultsPage
