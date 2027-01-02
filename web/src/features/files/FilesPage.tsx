'use client'

import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useParams, useRouter } from 'next/navigation'
import { Button } from '@/components/ui/Button'
import { DropdownMenu, type MenuEntry } from '@/components/ui/Menu'
import { EmptyState, ErrorState, Loading } from '@/components/ui/State'
import { ChevronDownIcon, CloudIcon, HardDriveIcon, VaultIcon, CheckIcon } from '@/components/ui/icons'
import { FileBrowser } from '@/features/files/FileBrowser'
import { authSource } from '@/features/files/source'
import { normalizePath, type Entry } from '@/features/files/entries'
import { useOpenVaults, VAULT_POLL_MS, type ReachableVault } from '@/features/vaults/reach'
import { syncTrouble } from '@/features/vaults/troubles'
import { SyncTroubleNote, SyncTroubleSince } from '@/features/vaults/SyncTrouble'
import { CloudFolder, ServerMark } from '@/features/files/server/ServerMark'
import type { ServerAction } from '@/features/files/server/ServerSpaceDialog'
import { canStore, commonStore, STORE_NAME } from '@/models/storedWhere'
import dynamic from 'next/dynamic'

const IdentityLockState = dynamic(() => import('@/features/vaults/identity/IdentityLock').then(m => m.IdentityLockState), { ssr: false })
const ShareDialog = dynamic(() => import('@/features/shares/ShareDialog').then(m => m.ShareDialog), { ssr: false })
const RecoveryHistorySheet = dynamic(() => import('@/features/recovery/RecoveryHistorySheet'), { ssr: false })
const TrashSheet = dynamic(() => import('@/features/trash/TrashSheet'), { ssr: false })
const ServerSpaceDialog = dynamic(() => import('@/features/files/server/ServerSpaceDialog').then(m => m.ServerSpaceDialog), { ssr: false })
import { useCan } from '@/lib/permissions'
import { useSharingPolicy } from '@/features/shares/policy'
import { NAME } from '@/features/packages/name'
import Link from 'next/link'

const LAST_VAULT = 'vaulthalla-ui-last-vault'

const STORES = [
  ['disk', HardDriveIcon],
  ['cloud', CloudIcon],
] as const

const encodePath = (path: string) =>
  normalizePath(path)
    .split('/')
    .filter(Boolean)
    .map(encodeURIComponent)
    .join('/')

export const filesHref = (vaultId: number, path = '/') => {
  const encoded = encodePath(path)
  return `/files/${vaultId}${encoded ? `/${encoded}` : ''}`
}

const troubleOf = (v: ReachableVault) => (v.is_active ? syncTrouble(v.sync_state) : null)

// Of the vault's id and name alone: what else is read again of it must not make the browser begin anew.
const useSource = (id?: number, name?: string) =>
  useMemo(() => (id === undefined || name === undefined ? null : authSource({ id, name })), [id, name])

export function FilesPage() {
  const router = useRouter()
  const params = useParams<{ slug?: string[] }>()
  const slug = useMemo(() => params.slug ?? [], [params.slug])
  const vaultParam = slug[0] ? Number(slug[0]) : null
  const path = useMemo(() => normalizePath(slug.slice(1).map(s => decodeURIComponent(s)).join('/')), [slug])
  const vaults = useOpenVaults(VAULT_POLL_MS)
  const canCreateVault = useCan({ anyOf: ['admin.vaults.self.create', 'admin.vaults.user.create', 'admin.vaults.admin.create'] })
  const [shareTarget, setShareTarget] = useState<Entry | null>(null)
  const [historyTarget, setHistoryTarget] = useState<Entry | null>(null)
  const [trashOpen, setTrashOpen] = useState(false)
  const canEditVault = useCan({ anyOf: ['admin.vaults.self.edit', 'admin.vaults.user.edit', 'admin.vaults.admin.edit'] })
  const [space, setSpace] = useState<{ action: ServerAction; entries: Entry[] } | null>(null)
  // A hybrid vault: the two choices, for what is at its top. `kept` is listed only by a vault whose files may leave its disk
  // (strategy cache).
  const serverActions = useCallback(
    (targets: Entry[]): MenuEntry[] =>
      !canEditVault ? []
      : canStore(targets) ?
        STORES.map(([key, icon]) => ({
          key,
          label: STORE_NAME[key],
          icon,
          checked: commonStore(targets) === key,
          onSelect: () => setSpace({ action: key, entries: targets }),
        }))
      : targets.some(t => t.kept === undefined) ? []
      : (
          [
            ['keep', 'Keep on server…', targets.some(t => !t.kept)],
            ['unkeep', 'Stop keeping on server…', targets.some(t => t.kept)],
            ['free', 'Free server space…', targets.some(t => !t.kept && t.onServer !== false)],
          ] as [ServerAction, string, boolean][]
        ).flatMap(([key, label, offered]) =>
          offered ? [{ key, label, icon: HardDriveIcon, onSelect: () => setSpace({ action: key, entries: targets }) }] : [],
        ),
    [canEditVault],
  )
  // No "Share link…" while the operator allows no kind of link (sharing.*); the daemon would refuse it.
  const canShare = useSharingPolicy().modes.length > 0

  const list = useMemo(() => vaults.data ?? [], [vaults.data])
  const vault = list.find(v => v.id === vaultParam) ?? null

  // No vault in the URL (or an unknown one): go to the last used vault, else the first.
  useEffect(() => {
    if (!list.length || vault) return
    let last: number | null = null
    try {
      last = Number(localStorage.getItem(LAST_VAULT)) || null
    } catch {
      last = null
    }
    const fallback = list.find(v => v.id === last) ?? list[0]
    router.replace(filesHref(fallback.id))
  }, [list, vault, router])

  useEffect(() => {
    if (!vault) return
    try {
      localStorage.setItem(LAST_VAULT, String(vault.id))
    } catch {
      // Remembering the vault is a convenience.
    }
  }, [vault])

  const source = useSource(vault?.id, vault?.name)

  if (vaults.isPending) return <Loading rows={8} className="mt-13" />
  if (vaults.error) return <ErrorState error={vaults.error} onRetry={() => void vaults.refetch()} />
  if (!list.length)
    return (
      <EmptyState
        icon={VaultIcon}
        title="No vaults yet"
        description={canCreateVault ? 'Create a vault to start storing files.' : 'Ask an administrator to give you access to a vault.'}
        action={
          canCreateVault ? (
            <Button asChild variant="primary">
              <Link href="/vaults/new">Create a vault</Link>
            </Button>
          ) : undefined
        }
      />
    )
  if (!vault || !source) return <Loading rows={8} className="mt-13" />

  // The picker's code comes with its first use.
  const openPacking = async (vaultId: number, targets: Entry[]) => {
    const { startWith } = await import('@/features/packages/start')
    router.push(startWith(vaultId, targets))
  }

  const switcher = (
    <DropdownMenu
      label="Switch vault"
      align="start"
      entries={list.map(v => {
        const its = troubleOf(v)
        return {
          key: String(v.id),
          label: v.name,
          icon: v.id === vault.id ? CheckIcon : v.type === 's3' ? CloudIcon : HardDriveIcon,
          note: its ? <SyncTroubleNote trouble={its} /> : undefined,
          onSelect: () => router.push(filesHref(v.id)),
        }
      })}
      trigger={
        <Button variant="secondary" size="sm" className="max-w-[14rem]">
          {vault.type === 's3' ? <CloudIcon aria-hidden /> : <HardDriveIcon aria-hidden />}
          <span className="truncate">{vault.name}</span>
          <ChevronDownIcon aria-hidden className="!size-3 text-fg-subtle" />
        </Button>
      }
    />
  )

  // A protected vault's lock state and "Lock now" (design/core/identity-gates.md); nothing for any other vault.
  const lockState = vault.identity_check.required ? <IdentityLockState check={vault.identity_check} /> : null
  // Beside the vault's name, which the path says where there is only one.
  const trouble = troubleOf(vault)
  const failing = trouble ? <SyncTroubleSince vaultId={vault.id} trouble={trouble} tight={path !== '/'} /> : null

  return (
    <>
      <h1 className="sr-only">Files in {vault.name}</h1>
      <FileBrowser
        source={source}
        path={path}
        onNavigate={next => router.push(filesHref(vault.id, next))}
        leading={
          list.length > 1 ? (
            <>
              {switcher}
              {failing}
            </>
          ) : null
        }
        status={
          <>
            {list.length > 1 ? null : failing}
            {lockState}
          </>
        }
        onShare={canShare ? setShareTarget : undefined}
        onPack={canShare ? { label: `New ${NAME.one}…`, start: targets => void openPacking(vault.id, targets) } : undefined}
        onRecoveryHistory={setHistoryTarget}
        onTrash={() => setTrashOpen(true)}
        serverActions={serverActions}
        ServerMark={ServerMark}
        FolderNote={CloudFolder}
      />
      {space ? <ServerSpaceDialog {...space} vault={vault} onClose={() => setSpace(null)} /> : null}
      {trashOpen ? <TrashSheet vault={vault} onClose={() => setTrashOpen(false)} /> : null}
      {shareTarget ? <ShareDialog vaultId={vault.id} target={shareTarget} onGift={() => void openPacking(vault.id, [shareTarget])} onClose={() => setShareTarget(null)} /> : null}
      {historyTarget ? (
        <RecoveryHistorySheet
          vaultId={vault.id}
          isS3={vault.type === 's3'}
          target={historyTarget}
          onClose={() => setHistoryTarget(null)}
        />
      ) : null}
    </>
  )
}
