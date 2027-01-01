import type React from 'react'
import dynamic from 'next/dynamic'
import type { Requirement } from '@/lib/permissions'
import type { NavSign } from '@/components/shell/syncSignal'
import { NAME } from '@/features/packages/name'
import {
  CloudIcon,
  ArrowRightArrowLeftIcon,
  EnvelopeIcon,
  FileShieldIcon,
  FolderIcon,
  GaugeHighIcon,
  GiftIcon,
  KeySkeletonIcon,
  LinkIcon,
  LockIcon,
  PeopleGroupIcon,
  SackDollarIcon,
  ServerIcon,
  ShareNodesIcon,
  ShieldKeyholeIcon,
  SlidersIcon,
  UsersIcon,
  VaultIcon,
} from '@/components/ui/icons'

// With the sign it carries while files are on their way. Loaded with NavSync, not with every route.
const SyncIcon = dynamic(() => import('@/features/vaults/progress/NavSync').then(m => m.SyncIcon), { ssr: false })

export interface NavItem {
  label: string
  href: string
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>
  requires?: Requirement
  keywords?: string
  // Shown only while this live signal is on (e.g. there are open sync conflicts the account can resolve).
  shownWhen?: NavSignal
  // What the entry says now (useVisibleNav fills it in): the Sync entry while files are on their way.
  sign?: NavSign | null
  // How many changes wait for a decision there.
  waiting?: { count: number; text: string } | null
}

export type NavSignal = 'syncConflicts' | 'cloudStorage' | 'lockbox' | 'sync'

export interface NavSection {
  label?: string
  items: NavItem[]
}

// The whole console in one map. Items are filtered by the session's permissions (UI only; the server enforces).
export const NAV: NavSection[] = [
  {
    items: [
      { label: 'Files', href: '/files', icon: FolderIcon, keywords: 'browse upload download fs' },
      { label: 'Shares', href: '/shares', icon: ShareNodesIcon, keywords: 'links public' },
      { label: NAME.Many, href: NAME.href, icon: GiftIcon, keywords: 'package packaged gift send files zip download link recipient' },
      // Shown with the server's lockbox.v1 capability; admin.lockbox.use sends and opens, manage_all oversees.
      {
        label: 'Lockboxes',
        href: '/lockboxes',
        icon: LockIcon,
        requires: { anyOf: ['admin.lockbox.use', 'admin.lockbox.manage_all'] },
        shownWhen: 'lockbox',
        keywords: 'lockbox credentials password request client one-time sealed secret',
      },
      {
        label: 'Vaults',
        href: '/vaults',
        icon: VaultIcon,
        requires: { anyOf: ['admin.vaults.self.view', 'admin.vaults.user.view', 'admin.vaults.admin.view'] },
        keywords: 'storage buckets local s3',
      },
      // Shown with the server's sync.progress capability to whoever sees a vault with a bucket.
      { label: 'Sync', href: '/sync', icon: SyncIcon, shownWhen: 'sync', keywords: 'upload progress copies buckets providers s3 parity' },
      // Everyone pairs Vaulthalla Desktop to their own account; super admins also see /devices/all.
      { label: 'Devices', href: '/devices', icon: LinkIcon, keywords: 'pair paired desktop mac revoke remote' },
    ],
  },
  {
    label: 'Access',
    items: [
      { label: 'Users', href: '/users', icon: UsersIcon, requires: { permission: 'admin.identities.users.view' } },
      { label: 'Groups', href: '/groups', icon: PeopleGroupIcon, requires: { permission: 'admin.identities.groups.view' } },
      {
        label: 'Roles',
        href: '/roles',
        icon: ShieldKeyholeIcon,
        requires: { anyOf: ['admin.roles.admin.view', 'admin.roles.vault.view'] },
        keywords: 'permissions rbac',
      },
    ],
  },
  {
    label: 'Storage & cost',
    items: [
      {
        label: 'Provider credentials',
        href: '/credentials',
        icon: KeySkeletonIcon,
        requires: { prefix: 'admin.keys.api' },
        keywords: 'api keys s3 r2 aws',
      },
      { label: 'Cost control', href: '/cost', icon: SackDollarIcon, requires: { superAdmin: true }, keywords: 'budget pricing spend' },
      { label: 'S3 gateway', href: '/s3-gateway', icon: CloudIcon, requires: { permission: 'admin.s3_gateway.view' } },
      // Shown with the server's managed-storage capability, the view permission and storage available.
      { label: 'Managed storage', href: '/managed-storage', icon: CloudIcon, shownWhen: 'cloudStorage', keywords: 'bucket backup plan' },
    ],
  },
  {
    label: 'System',
    items: [
      {
        label: 'Sync conflicts',
        href: '/sync-conflicts',
        icon: ArrowRightArrowLeftIcon,
        shownWhen: 'syncConflicts',
        keywords: 'sync conflict resolve keep local remote s3',
      },
      { label: 'Health', href: '/health', icon: GaugeHighIcon, requires: { permission: 'admin.stats.view' }, keywords: 'dashboard stats status' },
      {
        label: 'Audit trail',
        href: '/audit',
        icon: FileShieldIcon,
        requires: { permission: 'admin.audits.view' },
        keywords: 'audit log hipaa compliance events sign-in history',
      },
      {
        label: 'Linked servers',
        href: '/linked-servers',
        icon: ServerIcon,
        requires: { superAdmin: true },
        keywords: 'peer link pair server mirror mirrored vaults',
      },
      { label: 'Notifications', href: '/notifications', icon: EnvelopeIcon, requires: { superAdmin: true }, keywords: 'operator email' },
      { label: 'Settings', href: '/settings', icon: SlidersIcon, requires: { superAdmin: true }, keywords: 'config' },
    ],
  },
]
