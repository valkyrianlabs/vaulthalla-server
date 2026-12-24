'use client'

import React, { useEffect, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useWs } from '@/lib/query'
import { QueryState } from '@/components/ui/State'
import { PackageEditor } from '@/features/packages/PackageEditor'
import { usePackage } from '@/features/packages/api'
import { toPackage, toSelection } from '@/features/packages/model'
import { clearStart, startOf } from '@/features/packages/start'

export const EditorPage = ({ id }: { id?: string }) => {
  const vaults = useWs('storage.vault.list', null, { staleTime: 60_000 })
  const params = useSearchParams()
  const startStep = params.get('step') === 'wrap' ? 'wrap' : 'pick'
  if (id) return <Existing id={id} vaults={vaults} startStep={startStep} />
  return <QueryState query={vaults}>{data => <Fresh vaults={data.vaults} startVault={Number(params.get('vault')) || undefined} />}</QueryState>
}

const Fresh = ({ vaults, startVault }: { vaults: { id: number; name: string }[]; startVault?: number }) => {
  const [start] = useState(() => startOf(startVault))
  useEffect(clearStart, [])
  return <PackageEditor vaults={vaults} startVault={startVault} start={start} startPath={start?.[0]?.path} />
}

const Existing = ({ id, vaults, startStep }: { id: string; vaults: ReturnType<typeof useWs<'storage.vault.list'>>; startStep: 'pick' | 'wrap' }) => {
  const saved = usePackage(id)
  return (
    <QueryState query={vaults}>
      {data => (
        <QueryState query={saved}>
          {({ package: pack, picks }) => <PackageEditor vaults={data.vaults} pack={toPackage(pack)} start={toSelection(picks)} startStep={startStep} />}
        </QueryState>
      )}
    </QueryState>
  )
}
