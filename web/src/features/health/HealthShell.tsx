'use client'

import React from 'react'
import { usePathname } from 'next/navigation'
import { PageHeader } from '@/components/ui/Panel'
import { LinkTabs, type LinkTab } from '@/components/ui/Tabs'
import { ErrorState } from '@/components/ui/State'
import { ChartLineIcon, FolderTreeIcon, GaugeHighIcon, HardDriveIcon, MicrochipIcon } from '@/components/ui/icons'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { WsError } from '@/lib/ws/errors'
import { useHealthPush } from '@/features/health/findings/push'
import { useHashAnchor } from '@/features/health/hooks'

const TABS: LinkTab[] = [
  { href: '/health', label: 'Overview', icon: GaugeHighIcon, exact: true },
  { href: '/health/runtime', label: 'Runtime', icon: MicrochipIcon },
  { href: '/health/filesystem', label: 'Filesystem', icon: FolderTreeIcon },
  { href: '/health/storage', label: 'Storage', icon: HardDriveIcon },
  { href: '/health/activity', label: 'Activity', icon: ChartLineIcon },
]

export const HealthTabs = ({ className }: { className?: string }) => <LinkTabs tabs={TABS} className={className} />

// Every health command needs admin.stats.view on the server; without it the page shows the denied state instead of a
// page of refusals. Every health view follows health.changed while mounted (findings/push.ts). The overview brings its own
// header.
export const HealthShell = ({ children }: { children: React.ReactNode }) => {
  const canView = useCan(STATS_VIEW)
  const pathname = usePathname() ?? ''
  useHealthPush(canView)
  useHashAnchor(pathname)
  if (!canView) return <ErrorState error={new WsError('denied', 'Health needs the "view stats" admin permission.')} />
  if (pathname === '/health') return <>{children}</>
  return (
    <div className="w-full">
      <PageHeader title="Health" description="Live runtime, filesystem, storage and activity readings, as the server reports them." className="mb-4" />
      <HealthTabs className="mb-6" />
      {children}
    </div>
  )
}
