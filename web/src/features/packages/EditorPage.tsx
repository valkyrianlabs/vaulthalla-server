'use client'

import React, { useEffect, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import type { UseQueryResult } from '@tanstack/react-query'
import { VaultIcon } from '@/components/ui/icons'
import { EmptyState, QueryState } from '@/components/ui/State'
import { PackageEditor } from '@/features/packages/PackageEditor'
import { usePackage } from '@/features/packages/api'
import { toPackage, toSelection, type PackageInfo } from '@/features/packages/model'
import { useOpenVaults, type ReachableVault } from '@/features/vaults/reach'
import { NAME } from '@/features/packages/name'
import { clearStart, startOf } from '@/features/packages/start'

export const EditorPage = ({ id }: { id?: string }) => {
  const vaults = useOpenVaults()
  const params = useSearchParams()
  const startStep = params.get('step') === 'wrap' ? 'wrap' : 'pick'
  if (id) return <Existing id={id} vaults={vaults} startStep={startStep} />
  return <QueryState query={vaults}>{data => <Fresh vaults={data} startVault={Number(params.get('vault')) || undefined} />}</QueryState>
}

const Fresh = ({ vaults, startVault }: { vaults: { id: number; name: string }[]; startVault?: number }) => {
  const [start] = useState(() => startOf(startVault))
  useEffect(clearStart, [])
  if (!vaults.length) return <NoVault title="There is no vault you can open" description={`A ${NAME.one} is made of files in a vault. Create one under Files, or ask whoever runs this server for access.`} />
  return <PackageEditor vaults={vaults} startVault={startVault} start={start} startPath={start?.[0]?.path} />
}

const Existing = ({ id, vaults, startStep }: { id: string; vaults: UseQueryResult<ReachableVault[], Error>; startStep: 'pick' | 'wrap' }) => {
  const saved = usePackage(id)
  return (
    <QueryState query={vaults}>
      {data => (
        <QueryState query={saved}>
          {({ package: pack, picks, added }) =>
            data.some(v => v.id === pack.vault_id) ?
              <Loaded vaults={data} pack={toPackage(pack)} picks={picks} added={added} startStep={startStep} />
            : <NoVault title="You can’t open its vault any more" description={`Whoever manages the vault can give you access again. You can still end the ${NAME.one} from the list.`} />
          }
        </QueryState>
      )}
    </QueryState>
  )
}

// What was picked is read once: an answer that comes again must not look like something was picked anew.
const Loaded = ({ picks, ...rest }: { vaults: { id: number; name: string }[]; pack: PackageInfo; picks: Parameters<typeof toSelection>[0]; added: number; startStep: 'pick' | 'wrap' }) => {
  const [start] = useState(() => toSelection(picks))
  return <PackageEditor {...rest} start={start} />
}

const NoVault = (text: { title: string; description: string }) => <EmptyState className="panel" icon={VaultIcon} {...text} />
