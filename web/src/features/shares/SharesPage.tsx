'use client'

import React, { useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { useWs } from '@/lib/query'
import { PageHeader } from '@/components/ui/Panel'
import { Select } from '@/components/ui/Field'
import { ShareLinkList } from '@/features/shares/ShareLinks'

const SharedThrough = dynamic(() => import('@/features/peers/SharedThrough').then(m => m.SharedThrough), { ssr: false })

export function SharesPage() {
  const vaults = useWs('storage.vault.list', null, { staleTime: 60_000 })
  const [vaultId, setVaultId] = useState<number | undefined>(undefined)
  const names = useMemo(() => new Map((vaults.data?.vaults ?? []).map(v => [v.id, v.name])), [vaults.data])

  return (
    <>
      <PageHeader
        title="Shares"
        description="Every share link across your vaults. Make new ones from a file or folder in Files. A link’s address is only shown when it is made or replaced."
        actions={
          <div className="w-56">
            <Select aria-label="Filter by vault" value={vaultId ?? ''} onChange={event => setVaultId(event.target.value ? Number(event.target.value) : undefined)}>
              <option value="">All vaults</option>
              {(vaults.data?.vaults ?? []).map(v => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </Select>
          </div>
        }
      />
      <ShareLinkList vaultId={vaultId} vaultNames={names} emptyText="No share links yet. Share a file or folder from Files." />
      <SharedThrough only="links" />
    </>
  )
}
