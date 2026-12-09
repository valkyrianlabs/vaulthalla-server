'use client'

import React from 'react'
import { InlineError } from '@/components/ui/State'
import { formatBytes, formatDate } from '@/lib/format'
import { useWs } from '@/lib/query'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import { OPAQUE_COPY as C } from './copy'
import { dumpCommand, generationText, objectsText, retentionText, sortVaults, type OpaqueVault } from './model'

// Opaque vaults hosted here (#553): read-outs only, for super admins (the server refuses anyone else). They are in no
// other vault list and nothing links into them: no files, shares, keys, sync or settings exist for one. Hidden when
// there are none.

const Fact = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <div className="min-w-0">
    <dt className="text-fg-subtle text-xs">{label}</dt>
    <dd className="text-fg-muted truncate text-sm tabular">{children}</dd>
  </div>
)

const OpaqueRow = ({ v }: { v: OpaqueVault }) => (
  <li className="px-5 py-3.5" data-testid="opaque-vault-row">
    <div className="flex flex-wrap items-baseline justify-between gap-2">
      <span className="text-fg truncate font-medium">{v.display_name}</span>
      <span className="text-fg-subtle text-xs tabular">#{v.vault_id} · {formatDate(v.created_at)}</span>
    </div>
    <dl className="mt-2 grid grid-cols-2 gap-x-6 gap-y-2 md:grid-cols-4">
      <Fact label={C.storage}>{formatBytes(v.storage_bytes)}</Fact>
      <Fact label={C.objects}>{objectsText(v)}</Fact>
      <Fact label={C.lastGeneration}>{generationText(v)}</Fact>
      <Fact label={C.generationsKept}>{retentionText(v)}</Fact>
      <Fact label={C.keyOwner}>
        <span className="font-mono text-xs" title={v.key_owner.node_id}>{C.node(v.key_owner.node_id)}</span>
      </Fact>
      <Fact label={C.keyFingerprint}>
        <span className="font-mono text-xs" title={v.key_owner.key_fingerprint}>{v.key_owner.key_fingerprint}</span>
      </Fact>
      <Fact label={C.vaultUid}>
        <span className="font-mono text-xs" title={v.vault_uid}>{v.vault_uid}</span>
      </Fact>
    </dl>
    <p className="text-fg-subtle mt-3 text-xs">{C.dumpHint}</p>
    <CommandCopy command={dumpCommand(v)} label={C.dumpCommandLabel} />
  </li>
)

export const HostedOpaqueVaults = () => {
  const opaque = useWs('vault.opaque.list', null, {
    select: data => sortVaults(data.opaque_vaults ?? []),
    refetchInterval: 60_000,
    retry: false,
  })
  if (opaque.error) return <InlineError error={opaque.error} className="mt-6" />
  const rows = opaque.data ?? []
  if (!rows.length) return null

  return (
    <section className="panel mt-6" data-testid="opaque-vaults">
      <div className="border-line border-b px-5 py-3.5">
        <h2 className="text-fg text-[15px] font-semibold">{C.title}</h2>
        <p className="text-fg-subtle mt-0.5 text-sm">{C.description}</p>
      </div>
      <ul className="divide-line divide-y">
        {rows.map(v => (
          <OpaqueRow key={v.vault_id} v={v} />
        ))}
      </ul>
    </section>
  )
}

export default HostedOpaqueVaults
