'use client'

import React from 'react'
import { useHello } from '@/lib/hello'
import { PageHeader, Panel } from '@/components/ui/Panel'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { ArrowsRotateIcon } from '@/components/ui/icons'
import { CopiesKey, VaultCopies } from '@/features/vaults/progress/Copies'
import { Rounds } from '@/features/vaults/progress/SyncProgress'
import { OutsideChanges } from '@/features/outside/OutsideChanges'
import { useSyncProgress } from '@/features/vaults/progress/push'
import { byName, overviewText } from '@/features/vaults/progress/model'

// Every running sync and every copy this account may see, over all vaults: what Desktop's Sync page shows of a server.
// A vault's own Sync & cost tab shows the same of that vault, with its policy.
export const SyncPage = () => {
  const hello = useHello()
  const { capable, query, live } = useSyncProgress()
  const vaults = byName(query.data?.vaults ?? [])
  return (
    <div className="min-w-0">
      <PageHeader title="Sync" description={query.data && vaults.length ? (live ? overviewText(vaults) : 'Can’t reach the server. This is what it said last.') : 'What is being sent to your providers, and how complete each copy is.'} />
      {hello.isPending ?
        <div className="skeleton h-40" />
      : !capable ?
        <div className="panel">
          <EmptyState icon={ArrowsRotateIcon} title="This server does not report its sync yet" description="It needs a newer version of Vaulthalla." />
        </div>
      : query.error ?
        <div className="panel">
          <ErrorState error={query.error} onRetry={() => void query.refetch()} />
        </div>
      : !query.data ?
        <div className="skeleton h-40" />
      : !vaults.length ?
        <div className="panel">
          <EmptyState icon={ArrowsRotateIcon} title="No vault here syncs to a provider" description="Vaults with a bucket that you may see show up here." />
        </div>
      : <div className="space-y-4">
          <OutsideChanges />
          <Rounds vaults={vaults} serverNow={query.data.now} at={query.dataUpdatedAt} live={live} named />
          <Panel title="Copies" description="How complete each vault is at every provider. Looking costs no request to one.">
            <div className="divide-y divide-line/60" data-testid="sync-copies">
              {vaults.map(vault => (
                <VaultCopies key={vault.vault_id} vaultId={vault.vault_id} vaultName={vault.vault_name} />
              ))}
            </div>
            <CopiesKey />
          </Panel>
        </div>
      }
    </div>
  )
}
