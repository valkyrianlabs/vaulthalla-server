'use client'

import React, { useMemo } from 'react'
import Link from 'next/link'
import { Badge } from '@/components/ui/Badge'
import { useHelloCapability } from '@/lib/hello'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { useHealthFindings } from '@/features/health/findings/queries'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { syncTroubles, type SyncTrouble as Trouble } from '@/features/vaults/troubles'

// The vaults whose syncs fail, from the one list of findings: no question per vault. Empty for an account that may not read it.
export const useSyncTroubles = () => {
  const canView = useCan(STATS_VIEW)
  const capable = useHelloCapability('health.findings', canView)
  const findings = useHealthFindings(canView && capable).data?.findings
  return useMemo(() => syncTroubles(findings ?? []), [findings])
}

// Leads to the vault's runs, or to the finding for those who may not read them.
export const SyncTrouble = ({ vaultId, trouble }: { vaultId: number; trouble: Trouble }) => {
  const opens = useVaultLinks(true)
  return (
    <Link
      href={opens(vaultId, true) ? `/vaults/${vaultId}/sync` : `/health?finding=${trouble.finding}`}
      title={trouble.why ?? undefined}
      className="inline-flex max-w-full shrink-0 rounded-full transition-[filter] hover:brightness-125">
      <Badge tone={trouble.tone} dot>
        {trouble.word}
      </Badge>
    </Link>
  )
}
