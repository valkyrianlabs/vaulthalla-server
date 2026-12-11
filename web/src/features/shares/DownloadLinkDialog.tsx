'use client'

import React, { useState } from 'react'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Field, Select } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import type { Entry } from '@/features/files/entries'
import { DOWNLOAD_LINK_LIFETIMES, PRESETS, linkExpiry, presetOperations, publicUrl } from '@/features/shares/shareMeta'
import { OneTimeUrl } from '@/features/shares/ShareLinks'
import { IdentityWarnings } from '@/features/vaults/identity/IdentityWarnings'

// A direct download link: a public "download only" share whose address is the file itself (GET /download/link), copied
// as soon as it exists. The full dialog (ShareDialog) is for everything else a link can do.
export const DownloadLinkDialog = ({ vaultId, target, onClose }: { vaultId: number; target: Entry; onClose: () => void }) => {
  const isDir = target.kind === 'dir'
  const [lifetime, setLifetime] = useState('168h')
  const [url, setUrl] = useState<string | null>(null)
  const [warnings, setWarnings] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const roles = useWs('roles.vault.list', null, { staleTime: 5 * 60_000 })
  // Said before the link exists: a vault that needs an identity check, which links bypass.
  const vaultWarnings = useWs('share.link.list', { vault_id: vaultId, limit: 500 }, { select: d => d.warnings ?? [] })
  const roleId = roles.data?.roles.find(r => r.name === PRESETS.download.role)?.id ?? null

  const create = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!roleId) return setError(new Error('No share role template is available. Check Roles → Vault.'))
    setBusy(true)
    setError(null)
    try {
      const label = target.name || 'Shared files'
      const res = await api.send('share.link.create', {
        vault_id: vaultId,
        root_entry_id: target.id,
        root_path: target.path,
        target_type: isDir ? 'directory' : 'file',
        link_type: 'download',
        access_mode: 'public',
        allowed_ops: presetOperations('download', isDir),
        name: label,
        public_label: label,
        expires_at: linkExpiry(lifetime, Date.now()),
        duplicate_policy: 'reject',
        public_role_assignment: { vault_role_id: roleId },
      })
      const link = publicUrl(res.direct_url_path ?? res.public_url_path)
      setUrl(link)
      setWarnings(res.warnings ?? [])
      await invalidate('share.link.list')
      try {
        await navigator.clipboard.writeText(link)
        notify.success('Download link copied')
      } catch {
        // The dialog shows the link with its own Copy button.
      }
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        size="md"
        title={`Download link for “${target.name || 'this folder'}”`}
        description={isDir ? 'Opening the link downloads this folder as a zip.' : 'Opening the link downloads this file.'}>
        {url ? (
          <div className="space-y-4">
            <IdentityWarnings warnings={warnings} />
            <OneTimeUrl url={url} />
            <div className="flex justify-end">
              <Button variant="primary" onClick={onClose}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={create} className="space-y-4">
            <IdentityWarnings warnings={vaultWarnings.data} />
            <Field label="Works for" htmlFor="download-link-lifetime" hint="Anyone with the link can download until then. Revoke it any time under Shares.">
              <Select id="download-link-lifetime" value={lifetime} onChange={e => setLifetime(e.target.value)}>
                {DOWNLOAD_LINK_LIFETIMES.map(option => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </Field>
            <InlineError error={error} />
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={onClose}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={busy} disabled={roles.isPending}>
                Create and copy
              </Button>
            </div>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
