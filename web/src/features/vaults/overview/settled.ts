'use client'

import { useEffect, useState } from 'react'
import { useHelloCapability } from '@/lib/hello'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { useHealthFindings } from '@/features/health/findings/queries'
import { useCredentials, useUserNames } from '@/features/vaults/hooks'
import { useVaultBackend } from '@/features/vaults/VaultShell'
import type { VaultDetail } from '@/features/vaults/model'

const PATIENCE_MS = 1_500

// Whether the header above the tabs has all it is going to show: its badges, its owner and a failing sync arrive one after another
// and make it higher. What stands below waits for them, so that it is put down once.
export const useHeaderSettled = (vault: VaultDetail) => {
  const canView = useCan(STATS_VIEW)
  const asks = useHelloCapability('health.findings', canView) && canView
  const findings = useHealthFindings(asks)
  const backend = useVaultBackend(vault.id)
  const credentials = useCredentials(vault.type === 's3')
  const users = useUserNames()
  const [patient, setPatient] = useState(true)
  useEffect(() => {
    const timer = setTimeout(() => setPatient(false), PATIENCE_MS)
    return () => clearTimeout(timer)
  }, [])
  const waiting = patient && (backend.isPending || (asks && findings.isPending) || (!vault.owner && users.isPending) || credentials.isLoading)
  // Already known as the tab opens: nothing is held back.
  const [settled, setSettled] = useState(!waiting)
  // Once the header has been drawn as high as it is, and not with it.
  useEffect(() => {
    if (waiting || settled) return
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => setSettled(true))
    })
    return () => cancelAnimationFrame(frame)
  }, [waiting, settled])
  return settled
}
