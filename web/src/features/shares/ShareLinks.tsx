'use client'

import Link from 'next/link'
import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import type { ShareLink } from '@/models/linkShare'
import { useCalled } from '@/components/shell/commandPaletteStore'
import { Badge } from '@/components/ui/Badge'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { DropdownMenu } from '@/components/ui/Menu'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import { QueryState, EmptyState } from '@/components/ui/State'
import { Notice } from '@/components/ui/Notice'
import { Button } from '@/components/ui/Button'
import { EllipsisIcon, ArrowsRotateIcon, BanIcon, LinkIcon, PenIcon } from '@/components/ui/icons'
import { formatDate, formatInt, formatRelative, titleCase } from '@/lib/format'
import { describeAudience, describeLink, presetOf, shareState, shareStateTone, whatTheySee } from '@/features/shares/shareMeta'
import type { NewUrl } from '@/features/shares/OneTimeUrl'
import { addressOf, hostOf } from '@/features/shares/linkAddress'
import { sharingNotice, useSharingPolicy } from '@/features/shares/policy'
import { IdentityWarnings } from '@/features/vaults/identity/IdentityWarnings'
import { RefusedLine, TransferLine } from '@/features/transfers/TransferLine'
import { anyRunning } from '@/features/transfers/model'

// Both only after something was pressed, so the list doesn't wait for them.
const OneTimeUrl = dynamic(() => import('@/features/shares/OneTimeUrl').then(m => m.OneTimeUrl), { ssr: false })
const LinkForm = dynamic(() => import('@/features/shares/LinkForm').then(m => m.LinkForm), { ssr: false })

const seesOf = (share: ShareLink) =>
  whatTheySee({ preset: presetOf(share), named: share.access_mode === 'email_validated', isDirectory: share.target_type === 'directory' })

export const useShareActions = (onUrl: (made: NewUrl) => void) => {
  const rotate = async (share: ShareLink) => {
    const ok = await confirm({
      title: 'Replace this link?',
      description: 'The link people have now stops working at once. You get a new one to send, with the same settings.',
      confirmLabel: 'Replace link',
    })
    if (!ok) return
    try {
      const res = await api.send('share.link.rotate_token', { id: share.id })
      onUrl({ url: addressOf(res), sees: seesOf(share), place: { node_id: res.share.through.node_id, address: res.share.through.address } })
      await invalidate('share.link.list')
      notify.success('Link replaced')
    } catch (error) {
      notify.error(error, 'Could not replace the link')
    }
  }
  const revoke = async (share: ShareLink) => {
    const ok = await confirm({
      title: 'Revoke this link?',
      description: 'The link stops working for everyone, permanently.',
      confirmLabel: 'Revoke',
    })
    if (!ok) return
    try {
      await api.send('share.link.revoke', { id: share.id })
      await invalidate('share.link.list')
      notify.success('Link revoked')
    } catch (error) {
      notify.error(error, 'Could not revoke the link')
    }
  }
  return { rotate, revoke }
}

const opensAt = ({ address, name, node_id }: NonNullable<ShareLink['through']>) => (address ? `${hostOf(address)}${node_id ? ` (${name})` : ''}` : name)

const count = (n: number, what: string) => `${formatInt(n)} ${what}${n === 1 ? '' : 's'}`

const usesOf = (share: ShareLink) => {
  const downloads = share.download_count ?? 0
  return [
    count(share.access_count ?? 0, 'open'),
    share.link_type === 'upload' ? count(share.upload_count ?? 0, 'upload')
    : share.max_downloads ? `${formatInt(downloads)} of ${formatInt(share.max_downloads)} downloads`
    : count(downloads, 'download'),
  ].join(' · ')
}

export const ShareLinkRow = ({ share, vaultName, onUrl, onChange }: { share: ShareLink; vaultName?: string; onUrl: (made: NewUrl) => void; onChange: () => void }) => {
  const state = shareState(share)
  const { rotate, revoke } = useShareActions(onUrl)
  return (
    <div id={`share-${share.id}`} className="flex items-start gap-3 border-b border-line/60 px-4 py-3 last:border-0">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="min-w-0 truncate font-medium text-fg">{share.public_label || share.name || share.root_path}</span>
          <Badge tone={shareStateTone[state]}>{titleCase(state)}</Badge>
          <Badge tone="neutral">{describeLink(share)}</Badge>
          {state === 'active' && share.through?.problem ? (
            <Badge tone="warn" title={share.through.message ?? undefined}>
              {share.through.problem === 'away' ? 'Not connected' : share.through.problem === 'address_gone' ? 'Old address' : share.through.problem === 'stopped' ? `Stopped by ${share.through.name}` : 'Doesn’t open'}
            </Badge>
          ) : null}
        </div>
        <div className="mt-1 truncate text-xs text-fg-subtle">
          {vaultName ? `${vaultName} · ` : ''}
          <span className="font-mono">{share.root_path}</span>
        </div>
        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-faint tabular">
          <span title={(share.recipients ?? []).flatMap(r => r.email ?? []).join(', ') || undefined}>{describeAudience(share)}</span>
          <span>{usesOf(share)}</span>
          {share.through?.address || share.through?.node_id ? <span>Opens at {opensAt(share.through)}</span> : null}
          <span>{share.expires_at ? `Until ${formatDate(share.expires_at)}` : 'No end date'}</span>
          <span>Last used {formatRelative(share.last_accessed_at, 'never')}</span>
        </div>
        <TransferLine id={share.id} name={share.public_label || share.name || share.root_path} transfers={share.transfers} className="mt-1.5" />
        {state === 'active' ? <RefusedLine transfers={share.transfers} server={share.through?.name} className="mt-1.5" /> : null}
      </div>
      {state === 'revoked' ? null : (
        <DropdownMenu
          label="Link actions"
          entries={[
            { key: 'change', label: 'Change…', icon: PenIcon, onSelect: onChange },
            { key: 'rotate', label: 'Replace link…', icon: ArrowsRotateIcon, onSelect: () => void rotate(share) },
            { key: 'revoke', label: 'Revoke…', icon: BanIcon, danger: true, onSelect: () => void revoke(share) },
          ]}
          trigger={
            <button type="button" aria-label="Link actions" className="grid size-8 shrink-0 place-items-center rounded-md text-fg-subtle hover:bg-surface-3 hover:text-fg">
              <EllipsisIcon className="size-4" aria-hidden />
            </button>
          }
        />
      )}
    </div>
  )
}

// The operator turned sharing (or one kind of link) off: links are kept and can be managed, but not opened.
export const SharingNotice = ({ className }: { className?: string }) => {
  const notice = sharingNotice(useSharingPolicy())
  if (!notice) return null
  return (
    <Notice role="status" data-testid="sharing-disabled-notice" className={className}>
      {notice}
    </Notice>
  )
}

export const ShareLinkList = ({
  vaultId,
  rootEntryId,
  vaultNames,
  emptyText = 'No share links yet.',
}: {
  vaultId?: number
  rootEntryId?: number
  vaultNames?: Map<number, string>
  emptyText?: string
}) => {
  const query = useWs('share.link.list', vaultId ? { vault_id: vaultId, limit: 500 } : { limit: 500 }, {
    refetchInterval: q => (anyRunning((q.state.data?.shares ?? []).map(s => s.transfers)) ? 4_000 : 30_000),
  })
  const [made, setMade] = useState<NewUrl | null>(null)
  const [changing, setChanging] = useState<ShareLink | null>(null)
  // The palette leads to one link of the list: it comes into view and lights up for a moment.
  useCalled(what => {
    const row = what.startsWith('share-') ? document.getElementById(what) : null
    row?.scrollIntoView({ block: 'center' })
    row?.animate([{ background: 'var(--accent-soft)' }, { background: 'transparent' }], { duration: 1800, easing: 'ease-in' })
    return Boolean(row)
  })
  return (
    <div className="space-y-3">
      <SharingNotice />
      <IdentityWarnings warnings={query.data?.warnings} />
      {made ? <OneTimeUrl {...made} onDismiss={() => setMade(null)} /> : null}
      {changing ? (
        <Dialog open onOpenChange={open => !open && setChanging(null)}>
          <DialogContent size="lg" title={`Change the link to “${changing.public_label || changing.name || changing.root_path}”`} description="It stays the same link, so nobody needs a new one, unless you let it open at another address.">
            <LinkForm
              vaultId={changing.vault_id}
              target={{
                id: changing.root_entry_id,
                name: changing.root_path.split('/').filter(Boolean).at(-1) ?? '',
                path: changing.root_path,
                isDirectory: changing.target_type === 'directory',
                size: changing.transfers?.latest?.size_bytes ?? changing.transfers?.refused?.needs,
              }}
              link={changing}
              onChanged={moved => {
                setChanging(null)
                if (moved) setMade(moved)
                notify.success(moved ? 'Link moved' : 'Link changed')
              }}
              onCancel={() => setChanging(null)}
            />
          </DialogContent>
        </Dialog>
      ) : null}
      <QueryState query={query}>
        {data => {
          const shares = (data.shares ?? []).filter(s => rootEntryId === undefined || s.root_entry_id === rootEntryId)
          if (!shares.length)
            return (
              <EmptyState
                icon={LinkIcon}
                title={emptyText}
                description={rootEntryId === undefined ? 'Share a file or folder from Files and its link is listed here.' : undefined}
                action={
                  rootEntryId === undefined ?
                    <Button asChild>
                      <Link href="/files">Open Files</Link>
                    </Button>
                  : undefined
                }
              />
            )
          return (
            <div className="panel overflow-hidden">
              {shares.map(share => (
                <ShareLinkRow key={share.id} share={share} vaultName={vaultNames?.get(share.vault_id)} onUrl={setMade} onChange={() => setChanging(share)} />
              ))}
            </div>
          )
        }}
      </QueryState>
    </div>
  )
}
