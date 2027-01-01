'use client'

import { useEffect, useMemo, useState } from 'react'
import { usePathname } from 'next/navigation'
import { useVisibleNav } from '@/components/shell/useVisibleNav'
import { lastPlaces } from '@/components/shell/commandPaletteStore'
import { placeName } from '@/components/shell/palette/places'
import type { Entry } from '@/components/shell/palette/search'
import { useLockboxSignal, LOCKBOX_USE } from '@/features/lockboxes/access'
import { NAME } from '@/features/packages/name'
import { sharingPolicyFrom } from '@/features/shares/policy'
import { useHealthEntries } from '@/components/shell/palette/health'
import type { Found } from '@/features/settings/search'
import { opens } from '@/features/vaults/reach'
import { useServerPolicy } from '@/lib/serverPolicy'
import { meets, STATS_VIEW, type Requirement } from '@/lib/permissions'
import { useWs } from '@/lib/query'
import { logout, useSession } from '@/lib/session'
import {
  ChartLineIcon,
  DatabaseIcon,
  HistoryIcon,
  FolderIcon,
  GaugeHighIcon,
  GearIcon,
  GiftIcon,
  HardDriveIcon,
  KeySkeletonIcon,
  LinkIcon,
  LockIcon,
  PeopleGroupIcon,
  PlusIcon,
  RightFromBracketIcon,
  ServerIcon,
  ShareNodesIcon,
  ShieldKeyholeIcon,
  SlidersIcon,
  UserIcon,
  UserPlusIcon,
  VaultIcon,
} from '@/components/ui/icons'

export type Icon = React.ComponentType<React.SVGProps<SVGSVGElement>>
export interface Item extends Entry {
  icon: Icon
  // Where it leads; what follows a # is for the page to do (useCalled).
  href?: string
  run?: () => void
}

interface Known extends Item {
  href: string
  requires?: Requirement
}

const SUPER: Requirement = { superAdmin: true }

// Pages that have no entry of their own in the sidebar.
const page = (href: string, label: string, hint: string, icon: Icon, words: string, requires?: Requirement): Known => ({
  id: `page:${href}`, kind: 'page', href, label, hint, icon, words, requires, weight: 4,
})
const SUBPAGES: Known[] = [
  page('/account', 'Your account', '', UserIcon, 'profile password email passkey security sessions sign-in'),
  page('/health/storage', 'Storage', 'Health', HardDriveIcon, 'disk space used', STATS_VIEW),
  page('/health/filesystem', 'Filesystem', 'Health', HardDriveIcon, 'fuse mount', STATS_VIEW),
  page('/health/runtime', 'Runtime', 'Health', GaugeHighIcon, 'threads memory services sessions', STATS_VIEW),
  page('/health/database', 'Database', 'Health', DatabaseIcon, 'postgres connections cache slow queries tables', STATS_VIEW),
  page('/health/activity', 'Activity', 'Health', ChartLineIcon, 'events operations', STATS_VIEW),
  page('/devices/all', 'All devices', 'Devices', LinkIcon, 'everyone paired', SUPER),
  page('/linked-servers/mirrors', 'Mirrored vaults', 'Linked servers', ServerIcon, 'mirror copy takeover', SUPER),
  page('/settings/change', 'Change a setting step by step', 'Settings', SlidersIcon, 'help wizard guide', SUPER),
]

const action = (href: string, label: string, icon: Icon, words: string, requires?: Requirement): Known => ({
  id: `action:${href}`, kind: 'action', href, label, icon, words, requires, weight: 6,
})
const any = (stem: string, what: string): Requirement => ({ anyOf: ['self', 'user', 'admin'].map(who => `${stem}.${who}.${what}`) })
const ACTIONS: Known[] = [
  action('/vaults/new', 'New vault', PlusIcon, 'create add bucket storage', any('admin.vaults', 'create')),
  action('/users/new', 'Invite a user', UserPlusIcon, 'new create add account person', { permission: 'admin.identities.users.add' }),
  action('/linked-servers#link-server', 'Link a server', LinkIcon, 'pair peer connect mirror', SUPER),
  action('/devices#pair-device', 'Pair a device', LinkIcon, 'desktop mac connect add'),
  action('/groups#new-group', 'New group', PeopleGroupIcon, 'create add', { permission: 'admin.identities.groups.add' }),
  action('/roles/new', 'New role', ShieldKeyholeIcon, 'create add permissions', { anyOf: ['admin.roles.admin.add', 'admin.roles.vault.add'] }),
  action('/linked-servers#accept-link', 'Accept a link', ServerIcon, 'pair peer server code window', SUPER),
  action('/credentials/new', 'Add a provider credential', KeySkeletonIcon, 'aws s3 r2 backblaze key new', any('admin.keys.api', 'create')),
]

const NONE: never[] = []

// Everything the palette finds, for what this account may see. Lives while the palette is open; what it asks the server
// for stays cached, so opening it again is instant.
export const useEntries = () => {
  const user = useSession(state => state.user)
  const nav = useVisibleNav()
  const here = usePathname() ?? ''
  const lockbox = useLockboxSignal()
  const sharing = sharingPolicyFrom(useServerPolicy().data?.policy)
  const superAdmin = meets(user, SUPER)
  const held = { staleTime: 60_000, retry: false }
  const vaults = useWs('storage.vault.accessible.list', null, held).data?.vaults ?? NONE
  const users = useWs('auth.users.list', null, { ...held, enabled: meets(user, { permission: 'admin.identities.users.view' }) }).data?.users ?? NONE
  const groups = useWs('groups.list', null, { ...held, enabled: meets(user, { permission: 'admin.identities.groups.view' }) }).data?.groups ?? NONE
  const shares = useWs('share.link.list', { limit: 500 }, held).data?.shares ?? NONE
  const settings = useWs('settings.get', null, { ...held, enabled: superAdmin }).data?.settings

  // What the settings are called and the words they are found by: a large list, so it comes by itself.
  const [found, setFound] = useState<(Found & { words: string })[]>(NONE)
  useEffect(() => {
    if (!settings) return
    let gone = false
    void import('@/features/settings/search').then(({ searchIndex }) => {
      if (gone) return
      setFound(searchIndex(settings as unknown as Parameters<typeof searchIndex>[0]).map(e => ({ ...e, words: Object.values(e.words).join(' ') })))
    })
    return () => {
      gone = true
    }
  }, [settings])

  const pages = useMemo<Known[]>(
    () => [
      ...nav.flatMap(section =>
        section.items.map(item => ({
          id: `page:${item.href}`, kind: 'page' as const, href: item.href, label: item.label, hint: section.label ?? '', icon: item.icon as Icon, words: item.keywords, weight: 8,
        })),
      ),
      ...SUBPAGES.filter(p => meets(user, p.requires)),
    ],
    [nav, user],
  )

  const actions = useMemo<Item[]>(
    () => [
      ...(sharing.enabled ? [action(`${NAME.href}/new`, `New ${NAME.one}`, GiftIcon, 'package wrap send files link')] : []),
      ...ACTIONS.filter(a => meets(user, a.requires)),
      ...(lockbox && meets(user, { permission: LOCKBOX_USE }) ? [action('/lockboxes#new-lockbox', 'New lockbox', LockIcon, 'ask password secret client')] : []),
      { id: 'action:sign-out', kind: 'action', label: 'Sign out', icon: RightFromBracketIcon, words: 'log out logout leave', run: () => void logout() },
    ],
    [user, sharing.enabled, lockbox],
  )

  const health = useHealthEntries(meets(user, STATS_VIEW))
  const things = useMemo<Item[]>(() => {
    const names = new Map(vaults.map(v => [v.id, v.name]))
    return [
      ...vaults.flatMap((v): Item[] => [
        ...(opens(v) ? [{ id: `files:${v.id}`, kind: 'vault' as const, label: v.name, hint: 'Files', words: 'browse open vault', icon: FolderIcon, href: `/files/${v.id}`, weight: 7 }] : []),
        ...(v.manage ?
          ([
            ['', 'overview', 'usage vault', VaultIcon, 3],
            ['/access', 'access', 'roles people permissions', VaultIcon, -25],
            ['/shares', 'shares', 'links', ShareNodesIcon, -25],
            ['/sync', 'sync and cost', 'conflict interval budget', VaultIcon, -25],
            ['/settings', 'settings', 'name quota trash delete', GearIcon, -24],
            ['#trends', 'trends', 'chart history stored changes synced', ChartLineIcon, -25],
          ] as const).map(([tab, name, words, icon, weight]): Item => ({
            id: `vault:${v.id}${tab}`, kind: tab === '#trends' ? 'trend' : 'vault', label: [v.name, name].filter(Boolean).join(' '), hint: 'Vault', words, icon, href: `/vaults/${v.id}${tab}`, weight,
          }))
        : []),
      ]),
      ...users.filter(u => !u.remote).map((u): Item => ({ id: `user:${u.id}`, kind: 'user', label: u.name, hint: u.email ?? '', icon: UserIcon, href: `/users/${encodeURIComponent(u.name)}` })),
      ...groups.map((g): Item => ({ id: `group:${g.id}`, kind: 'group', label: g.name, hint: 'Group', words: g.description ?? '', icon: PeopleGroupIcon, href: `/groups?group=${g.id}` })),
      ...shares.filter(s => !s.revoked_at).map((s): Item => ({
        id: `share:${s.id}`, kind: 'share', label: s.public_label || s.name || s.root_path, hint: names.get(s.vault_id) ?? '', words: `${s.root_path} link`, icon: ShareNodesIcon, href: `/shares#share-${s.id}`, weight: -5,
      })),
      ...found.map((s): Item => ({ id: `setting:${s.id}`, kind: 'setting', label: s.label, hint: s.where.join(' › '), words: s.words, icon: SlidersIcon, href: s.href, weight: -10 })),
      ...health,
    ]
  }, [vaults, users, groups, shares, found, health])

  const recent = useMemo<Item[]>(() => {
    const byHref = new Map(pages.map(p => [p.href, p]))
    const known = { pages: byHref, vaults: new Map(vaults.map(v => [v.id, v.name])) }
    return lastPlaces()
      .filter(path => path !== here)
      .flatMap((path): Item[] => {
        const name = placeName(path, known)
        if (!name) return []
        const icon = byHref.get(path)?.icon ?? (path.startsWith('/files') ? FolderIcon : path.startsWith('/users') ? UserIcon : path.startsWith('/vaults') ? VaultIcon : HistoryIcon)
        return [{ id: `recent:${path}`, kind: 'recent', label: name.label, hint: name.hint, icon, href: path }]
      })
  }, [pages, vaults, here])

  return { pages, actions, things, recent }
}
