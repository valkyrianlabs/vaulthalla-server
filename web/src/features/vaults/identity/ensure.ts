'use client'

// Identity checks on the HTTP lanes (design/core/identity-gates.md). The ws commands of a protected vault refuse with
// step_up_required {family: identity} and the ws client runs the check itself; the HTTP lanes (downloads, uploads,
// previews) answer a bare 403 (a HEAD has no body), so a person's action on one asks first: when the vault is protected
// and this sign-in isn't verified, the same dialog runs, and the action continues once it passes. A vault no gate
// protects never asks anything (the cached vault list says so), so nothing changes while the gates are off.

import { useEffect, useState } from 'react'
import { api } from '@/lib/session'
import { fetchWs, queryClient, wsKey } from '@/lib/query'
import { requestStepUp } from '@/lib/stepUp'
import { WsError } from '@/lib/ws/errors'
import type { ReachableVault } from '@/features/vaults/reach'

type VaultList = { vaults?: unknown[] }

const cachedRow = (vaultId: number): ReachableVault | null => {
  const list = queryClient.getQueryData<VaultList>(wsKey('storage.vault.accessible.list', null))
  return ((list?.vaults ?? []) as ReachableVault[]).find(v => v.id === vaultId) ?? null
}

// Whether the vault is protected, from the cached vault list (read once when nothing is cached).
const isProtected = async (vaultId: number): Promise<boolean> => {
  let row = cachedRow(vaultId)
  if (!row) {
    const list = await fetchWs('storage.vault.accessible.list', null).catch(() => null)
    row = (list?.vaults ?? []).find(v => v.id === vaultId) ?? null
  }
  return Boolean(row?.identity_check?.required)
}

// True when the vault opens for this sign-in now, after an identity check if one was needed; false when the person
// dismissed it (the dialog has said so) or the check is paused.
export const ensureVaultIdentity = async (vaultId: number, lane = 'http'): Promise<boolean> => {
  if (!(await isProtected(vaultId))) return true
  const status = await api.send('auth.identity.status', null)
  if (status.verified) return true
  const refusal = status.paused_for
    ? new WsError('needs_confirmation', 'Identity checks are paused', 'identity_check_paused', {
        code: 'identity_check_paused',
        retry_after_seconds: status.paused_for,
        vault_id: vaultId,
      })
    : new WsError('needs_confirmation', 'Confirm it’s you to open this vault', 'step_up_required', {
        code: 'step_up_required',
        family: 'identity',
        target: null,
        methods: status.methods,
        max_age_seconds: status.idle_seconds,
        vault_id: vaultId,
      })
  return requestStepUp(refusal, lane)
}

// For a view that loads a vault's bytes over HTTP as soon as it renders (a preview): true at once for a vault no gate
// protects or a source that isn't a vault; otherwise false until the identity check passed.
export const useVaultIdentityReady = (vaultId: number | null, key: string): boolean => {
  const quick = vaultId === null || !cachedRow(vaultId)?.identity_check?.required
  const [ready, setReady] = useState<{ key: string; ok: boolean } | null>(null)
  useEffect(() => {
    if (quick || vaultId === null) return
    let live = true
    void ensureVaultIdentity(vaultId, 'preview')
      .catch(() => false)
      .then(ok => {
        if (live) setReady({ key, ok })
      })
    return () => {
      live = false
    }
  }, [quick, vaultId, key])
  return quick || (ready?.key === key && ready.ok)
}
