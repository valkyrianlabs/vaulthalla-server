'use client'

import React, { useId, useState } from 'react'
import Link from 'next/link'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import { useCan } from '@/lib/permissions'
import { isWsError } from '@/lib/ws/errors'
import { Panel } from '@/components/ui/Panel'
import { SwitchRow } from '@/components/ui/Choice'
import { confirm } from '@/components/ui/Confirm'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { VAULT_EDIT } from '@/features/vaults/hooks'
import type { VaultDetail } from '@/features/vaults/model'
import { IdentityLockState } from '@/features/vaults/identity/IdentityLock'
import { IdentityWarnings, S3_IDENTITY_WARNING, SHARE_IDENTITY_WARNING } from '@/features/vaults/identity/IdentityWarnings'
import type { WsContract } from '@/util/generated/wsContract'

type Answer = WsContract['vault.identity.status']['response']
type CutOff = Answer['cut_off']

const countOf = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

// What a change cuts off, by name: the gateway keys that reached the vault through a bound bucket, and its live links.
const CutOffList = ({ cutOff, lead }: { cutOff: CutOff; lead: string }) => {
  const keys = cutOff.s3_credentials
  const links = cutOff.share_links
  if (!keys.length && !links.length) return null
  return (
    <div className="rounded-control border border-line bg-surface-1 px-3 py-2.5 text-sm" data-testid="vault-identity-cut-off">
      <p className="text-fg">{lead}</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5 text-fg-muted">
        {keys.length ? (
          <li>
            {countOf(keys.length, 'S3 gateway key', 'S3 gateway keys')}:{' '}
            {keys.map(k => k.name || k.access_key).join(', ')}
          </li>
        ) : null}
        {links.length ? (
          <li>
            {countOf(links.length, 'share link', 'share links')}: {links.map(l => l.name || 'Unnamed link').join(', ')}
          </li>
        ) : null}
      </ul>
    </div>
  )
}

const summary = (cutOff: CutOff) => {
  const parts = [
    cutOff.s3_credentials.length ? countOf(cutOff.s3_credentials.length, 'S3 gateway key', 'S3 gateway keys') : null,
    cutOff.share_links.length ? countOf(cutOff.share_links.length, 'share link', 'share links') : null,
  ].filter(Boolean)
  return parts.length ? ` It cuts off ${parts.join(' and ')} that reach this vault now.` : ''
}

// Vault settings › Identity check (design/core/identity-gates.md): require a person to confirm it's them before this
// vault's contents open, and whether the S3 gateway and share links (which can't ask a person) may still reach it.
// Turning the check on needs only the vault's Edit permission; turning it off or allowing either surface needs this
// session to be identity verified, which the ws client asks for (the Step-up dialog) before the change is resent.
export const IdentityCheckPanel = ({ vault }: { vault: VaultDetail }) => {
  const ids = useId()
  const canEdit = useCan(VAULT_EDIT)
  const status = useWs('vault.identity.status', { vault_id: vault.id }, { retry: false })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [cutOff, setCutOff] = useState<CutOff | null>(null)

  const check = status.data?.identity_check ?? vault.identity_check
  if (!check) return null
  const own = check.by === 'vault'
  const byNode = check.by === 'node'
  const preview = !check.required ? status.data?.cut_off : undefined

  const change = async (body: { required?: boolean; allow_s3?: boolean; allow_shares?: boolean }) => {
    setError(null)
    if (body.required === true) {
      const ok = await confirm({
        title: 'Require an identity check?',
        description: `Opening “${vault.name}” will ask people to confirm it’s them (a passkey, or their password and code) once per sign-in, and again after an idle period or a lock. Agents can’t open it, and the S3 gateway and share links can’t reach it unless you allow them.${preview ? summary(preview) : ''}`,
        confirmLabel: 'Require it',
        tone: 'primary',
      })
      if (!ok) return
    }
    setBusy(true)
    try {
      const answer = await api.send('vault.identity.set', { vault_id: vault.id, ...body })
      setCutOff(answer.cut_off.s3_credentials.length || answer.cut_off.share_links.length ? answer.cut_off : null)
      await invalidate('vault.identity.status', 'storage.vault.get', 'storage.vault.list', 'auth.identity.status')
      notify.success('Identity check saved')
    } catch (e) {
      // A dismissed identity check changes nothing and isn't an error worth showing.
      if (!(isWsError(e) && e.code === 'step_up_required' && (e.data as { family?: string } | undefined)?.family === 'identity')) setError(e)
    } finally {
      setBusy(false)
    }
  }

  const extra = (status.data?.warnings ?? []).filter(w => w !== S3_IDENTITY_WARNING && w !== SHARE_IDENTITY_WARNING)

  return (
    <Panel
      id="identity-check"
      title="Identity check"
      description="Ask people to confirm it’s them before this vault’s files open, and keep AI agents out. Off by default."
      actions={<IdentityLockState check={check} />}>
      <div className="space-y-3" data-testid="vault-identity-panel">
        <SwitchRow
          id={`${ids}-required`}
          label="Require an identity check to open this vault"
          hint={
            byNode && !own ? (
              <>
                Every vault on this server needs one now (<Link className="underline" href="/settings/security#auth">Settings › Security</Link>). Turn this on to keep it if that changes.
              </>
            ) : own ? (
              'Files, previews, downloads and uploads ask for a passkey, or the password and a code, once per sign-in and again after a lock or an idle period. Cancelling never signs anyone out.'
            ) : (
              'Off: the vault opens with its permissions alone, as before.'
            )
          }
          checked={own}
          disabled={!canEdit || busy}
          onCheckedChange={required => void change({ required })}
        />
        {preview ? <CutOffList cutOff={preview} lead="Turning it on cuts off what reaches this vault now:" /> : null}
        {cutOff ? <CutOffList cutOff={cutOff} lead="Cut off by this change:" /> : null}
        <div className="space-y-3 border-l-2 border-line pl-3">
          <div className="space-y-2">
            <SwitchRow
              id={`${ids}-s3`}
              label="Allow the S3 gateway"
              hint="Gateway keys can still reach this vault while it is protected. They can’t confirm who is using them."
              checked={check.allow_s3}
              disabled={!canEdit || busy}
              onCheckedChange={allow_s3 => void change({ allow_s3 })}
            />
            <IdentityWarnings warnings={[S3_IDENTITY_WARNING]} />
          </div>
          <div className="space-y-2">
            <SwitchRow
              id={`${ids}-shares`}
              label="Allow share links"
              hint="Links into this vault can still be made and opened while it is protected. Anyone with a link gets in without an identity check."
              checked={check.allow_shares}
              disabled={!canEdit || busy}
              onCheckedChange={allow_shares => void change({ allow_shares })}
            />
            <IdentityWarnings warnings={[SHARE_IDENTITY_WARNING]} />
          </div>
        </div>
        <IdentityWarnings warnings={extra} />
        <InlineError error={error} />
        {!canEdit ? <p className="text-xs text-fg-subtle">Your role can view this setting but not change it.</p> : null}
      </div>
    </Panel>
  )
}

export default IdentityCheckPanel
