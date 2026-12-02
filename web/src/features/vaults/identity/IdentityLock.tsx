'use client'

import React, { useEffect, useState } from 'react'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { notify } from '@/components/ui/Toast'
import { LockIcon, ShieldCheckIcon } from '@/components/ui/icons'
import type { VaultIdentityCheck } from '@/features/vaults/model'

// The lock state of a protected vault (design/core/identity-gates.md): one identity check opens every protected vault
// of this sign-in for auth.identity_check.idle_seconds after its last use, so the state is the sign-in's
// (auth.identity.status), shown beside each protected vault. Nothing renders for a vault no gate protects.

export const useIdentityStatus = (enabled: boolean) =>
  useWs('auth.identity.status', null, { enabled, retry: false, staleTime: 10_000, refetchInterval: enabled ? 30_000 : false })

const useNow = (enabled: boolean) => {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!enabled) return
    const timer = setInterval(() => setNow(Date.now()), 15_000)
    return () => clearInterval(timer)
  }, [enabled])
  return now
}

const leftText = (seconds: number) => {
  if (seconds < 60) return 'under a minute left'
  const minutes = Math.round(seconds / 60)
  if (minutes < 120) return `${minutes} min left`
  return `${Math.round(minutes / 60)} h left`
}

export const lockProtectedVaults = async () => {
  try {
    await api.send('auth.identity.lock', null)
    await invalidate('auth.identity.status', 'storage.vault.list', 'storage.vault.get')
    notify.success('Protected vaults locked', 'They ask for an identity check the next time they open.')
  } catch (error) {
    notify.error(error, 'Could not lock the protected vaults')
  }
}

// "Locked", or "Unlocked · 8 min left" with a "Lock now" button.
export const IdentityLockState = ({ check, lockAction = true }: { check?: VaultIdentityCheck | null; lockAction?: boolean }) => {
  const required = Boolean(check?.required)
  const status = useIdentityStatus(required)
  const now = useNow(required)
  const [busy, setBusy] = useState(false)
  if (!required || !check) return null

  const verified = status.data ? status.data.verified : check.verified
  const expiresIn = status.data ? status.data.expires_in : check.expires_in
  const since = status.data ? (now - status.dataUpdatedAt) / 1000 : 0
  const left = expiresIn === null ? null : Math.max(0, expiresIn - since)
  const by = check.by === 'node' ? 'Every vault on this server needs an identity check' : 'This vault needs an identity check'

  if (!verified || left === 0)
    return (
      <span title={`${by} before it opens.`} data-testid="vault-identity-locked">
        <Badge tone="neutral">
          <LockIcon className="size-3" aria-hidden />
          Locked
        </Badge>
      </span>
    )

  const lockNow = async () => {
    setBusy(true)
    await lockProtectedVaults()
    setBusy(false)
  }
  return (
    <span className="inline-flex items-center gap-1.5" data-testid="vault-identity-unlocked">
      <span title={`${by}. You confirmed it’s you; it stays open while you use it.`}>
        <Badge tone="ok">
          <ShieldCheckIcon className="size-3" aria-hidden />
          Unlocked{left !== null ? ` · ${leftText(left)}` : ''}
        </Badge>
      </span>
      {lockAction ? (
        <Button variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={lockNow} loading={busy} data-testid="vault-identity-lock-now">
          Lock now
        </Button>
      ) : null}
    </span>
  )
}
