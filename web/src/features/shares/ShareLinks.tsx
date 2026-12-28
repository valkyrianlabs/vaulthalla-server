'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import type { ShareLink } from '@/models/linkShare'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { DropdownMenu } from '@/components/ui/Menu'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import { QueryState, EmptyState } from '@/components/ui/State'
import { CopyIcon, EllipsisIcon, ArrowsRotateIcon, BanIcon, LinkIcon, CheckIcon, PenIcon } from '@/components/ui/icons'
import { formatDate, formatInt, formatRelative } from '@/lib/format'
import { describeAudience, describeLink, presetOf, shareState, shareStateTone, whatTheySee } from '@/features/shares/shareMeta'
import { AddressCheck } from '@/features/shares/ShareThrough'
import { addressOf, hostOf, type Place } from '@/features/shares/linkAddress'
import { sharingNotice, useSharingPolicy } from '@/features/shares/policy'
import { cn } from '@/util/cn'
import { IdentityWarnings } from '@/features/vaults/identity/IdentityWarnings'
import { TransferLine } from '@/features/transfers/TransferLine'
import { anyRunning } from '@/features/transfers/model'

const LinkForm = dynamic(() => import('@/features/shares/LinkForm').then(m => m.LinkForm), { ssr: false })

interface NewUrl {
  url: string
  sees: string
  place: Place
}

// The link's one address, shown right after create or rotate (the server never returns it again), and what happens when
// somebody opens it.
export const OneTimeUrl = ({ url, sees, place, onDismiss }: NewUrl & { onDismiss?: () => void }) => {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url)
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
    } catch {
      notify.info('Copy the link manually', 'Clipboard access isn’t available here.')
    }
  }
  return (
    <div className="rounded-card border border-accent-line bg-accent-soft p-3.5">
      <div className="mb-2 flex items-center gap-2 text-sm font-medium text-fg">
        <LinkIcon className="size-4 text-accent-text" aria-hidden />
        The link is ready. Copy it now
        {onDismiss ? (
          <button type="button" className="ml-auto text-xs text-fg-subtle hover:text-fg" onClick={onDismiss}>
            Dismiss
          </button>
        ) : null}
      </div>
      <div className="flex items-center gap-2">
        <code className="min-w-0 flex-1 truncate rounded-md border border-line bg-black/40 px-2.5 py-2 font-mono text-xs text-fg" title={url}>
          {url}
        </code>
        <Button size="sm" variant="primary" onClick={copy}>
          {copied ? <CheckIcon aria-hidden /> : <CopyIcon aria-hidden />}
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
      <AddressCheck place={place} className="mt-2.5" />
      <p className="mt-2 text-[13px] text-fg-muted">{sees}</p>
      <p className="mt-2 text-xs text-fg-subtle">
        <a href={url} target="_blank" rel="noreferrer" className="text-accent-text hover:underline">
          Open it as they do
        </a>
        . It is only shown once; “Replace link” makes a new one later.
      </p>
    </div>
  )
}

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
    <div className="flex items-start gap-3 border-b border-line/60 px-4 py-3 last:border-0">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="min-w-0 truncate font-medium text-fg">{share.public_label || share.name || share.root_path}</span>
          <Badge tone={shareStateTone[state]}>{state}</Badge>
          <Badge tone="neutral">{describeLink(share)}</Badge>
          {state === 'active' && share.through?.problem ? (
            <Badge tone="warn" title={share.through.message ?? undefined}>
              {share.through.problem === 'away' ? 'not connected' : share.through.problem === 'address_gone' ? 'old address' : 'doesn’t open'}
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
    <p
      role="status"
      data-testid="sharing-disabled-notice"
      className={cn('rounded-control border border-warn-line bg-warn-soft px-3 py-2 text-sm text-warn', className)}>
      {notice}
    </p>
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
          if (!shares.length) return <EmptyState icon={LinkIcon} title={emptyText} />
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
