'use client'

import React from 'react'
import { formatDateTime } from '@/lib/format'
import { api } from '@/lib/session'
import { SwitchRow } from '@/components/ui/Choice'
import { notify } from '@/components/ui/Toast'
import { approveHint, COPY } from '@/features/managedStorage/copy'
import { newVaultsOn, pendingRequest } from '@/features/managedStorage/model'
import { useCloudView, useManagedStorageCapability, useManagedStorageStatus } from '@/features/managedStorage/queries'

// The new-vault page's switch (design/cloud/managed-remotes.md, "The console page"): shown for a local vault with the
// capability, the view permission and storage available, on when the server's standing policy is on (and not
// suspended). `checked` null: follow the policy.
export const useNewVaultManagedStorage = () => {
  const canView = useCloudView()
  const capable = useManagedStorageCapability(canView)
  const status = useManagedStorageStatus(canView && capable)
  const shown = canView && capable && !!status.data?.available
  return { shown, defaultOn: status.data ? newVaultsOn(status.data) : false }
}

export const NewVaultManagedStorageSwitch = ({
  checked,
  onCheckedChange,
  defaultOn,
}: {
  checked: boolean
  onCheckedChange: (on: boolean) => void
  defaultOn: boolean
}) => (
  <SwitchRow
    id="new-vault-managed-storage"
    label={COPY.newVaultSwitchLabel}
    hint={checked ? (defaultOn ? COPY.switchHintOn : `${COPY.switchHintOn} ${COPY.newVaultAsks}`) : COPY.switchHintOff}
    checked={checked}
    onCheckedChange={onCheckedChange}
  />
)

// After the vault is created: only a choice that differs from the server's policy is sent (the policy needs nothing).
// Switching it on here asks: the answer carries the request, waiting for approval on the server or a paired device.
export const applyNewVaultChoice = async (vaultId: number, on: boolean, defaultOn: boolean) => {
  if (on === defaultOn) return
  const entry = await api.send('cloud.storage.switch', { vault_id: vaultId, enabled: on, confirm: null })
  const request = pendingRequest(entry.request)
  if (request) notify.info(COPY.requested, approveHint(request, formatDateTime(new Date(request.expires_at * 1000).toISOString())))
}
