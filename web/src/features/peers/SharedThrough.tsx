'use client'

import React from 'react'
import Link from 'next/link'
import { useWs, useWsMutation } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { formatBytes, formatDate, formatInt, formatRelative } from '@/lib/format'
import type { Response } from '@/lib/ws/client'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { confirm } from '@/components/ui/Confirm'
import { DataTable } from '@/components/ui/DataTable'
import { Meter } from '@/components/ui/Stat'
import { StatusLine } from '@/components/ui/Notice'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { notify } from '@/components/ui/Toast'
import { NAME } from '@/features/packages/name'
import { perPeriod } from '@/features/share/quota'
import { hostOf } from '@/features/shares/linkAddress'
import { PROXY } from './proxyMirror'

type Overview = Response<'peer.proxy.list'>
type Server = Overview['servers'][number]
type Shared = Server['links'][number]

const KIND: Record<Shared['kind'], string> = { download: 'Download', access: 'Browse', upload: 'Upload', package: NAME.One }
const PERIOD: Record<string, string> = { '1d': 'today', '1w': 'in 7 days', '1m': 'in 30 days' }
export const periodText = (period: string) => PERIOD[period] ?? `in ${period}`

const nameOf = (link: Shared, server: Server) => link.name || (server.answered ? `${KIND[link.kind]} without a name` : `${KIND[link.kind]} ${link.id.slice(0, 8)}`)
const over = (link: Shared) => link.expires_at !== null && link.expires_at * 1000 < Date.now()

const amounts = (of: { period_bytes: number; month_bytes: number }, period: string) =>
  [`${formatBytes(of.period_bytes)} ${periodText(period)}`, period === '1m' ? '' : `${formatBytes(of.month_bytes)} in 30 days`].filter(Boolean).join(', ')

const Links = ({ server, links, period }: { server: Server; links: Shared[]; period: string }) => {
  const change = useWsMutation('peer.proxy.stop', {
    toPayload: ({ link, stopped }: { link: Shared; stopped: boolean }) => ({ server: server.node_id, link_id: link.id, stopped }),
    invalidates: ['peer.proxy.list'],
  })
  const set = (link: Shared, stopped: boolean) => change.mutate({ link, stopped }, { onError: error => notify.error(error, 'Could not change it') })
  const stop = async (link: Shared) => {
    const ok = await confirm({
      title: `Stop “${nameOf(link, server)}” here?`,
      description: `It doesn’t open at this server any more, and what is being downloaded ends within seconds. It stays so until an admin of this server allows it again. ${server.name} is told; the files there aren’t touched, and the link can be given to another server.`,
      confirmLabel: 'Stop it',
      tone: 'danger',
    })
    if (ok) set(link, true)
  }
  return (
    <DataTable
      rows={links}
      rowKey={l => l.id}
      columns={[
        {
          key: 'name',
          header: 'Link',
          sortValue: l => nameOf(l, server).toLowerCase(),
          className: 'py-2.5',
          cell: l => (
            <span className="block max-w-60 min-w-0 sm:max-w-72">
              <span className="block truncate font-medium text-fg" title={nameOf(l, server)}>
                {nameOf(l, server)}
              </span>
              <span className="block truncate text-xs text-fg-subtle">{[KIND[l.kind], l.address ? hostOf(l.address) : ''].filter(Boolean).join(' · ')}</span>
              <span className="block text-xs text-fg-subtle tabular sm:hidden">
                {formatBytes(l.period_bytes)} {periodText(period)}
                {l.running ? <span className="text-info"> · {formatInt(l.running)} running</span> : null}
              </span>
              {l.stopped_at ? <span className="block text-xs text-warn sm:hidden">Stopped here</span> : null}
            </span>
          ),
        },
        {
          key: 'state',
          header: 'State',
          hideBelow: 'sm',
          sortValue: l => (l.stopped_at ? 2 : l.running ? 0 : 1),
          cell: l =>
            l.stopped_at ?
              <span className="block">
                <Badge tone="warn">Stopped here</Badge>
                <span className="mt-1 block text-xs text-fg-subtle">{[formatRelative(l.stopped_at), l.stopped_by ? `by ${l.stopped_by}` : ''].filter(Boolean).join(' ')}</span>
              </span>
            : l.running ? <Badge tone="info" dot>{formatInt(l.running)} running</Badge>
            : over(l) ? <Badge tone="neutral">Over</Badge>
            : <Badge tone="ok">Open</Badge>,
        },
        { key: 'used', header: 'Last used', hideBelow: 'md', sortValue: l => l.used_at ?? 0, cell: l => <span className="whitespace-nowrap text-fg-muted">{formatRelative(l.used_at, 'Never')}</span> },
        { key: 'until', header: 'Until', hideBelow: 'lg', sortValue: l => l.expires_at ?? 1e12, cell: l => <span className="whitespace-nowrap text-fg-muted">{l.expires_at ? formatDate(l.expires_at) : 'No end date'}</span> },
        {
          key: 'volume',
          header: 'Went through',
          hideBelow: 'sm',
          sortValue: l => l.month_bytes,
          className: 'tabular',
          cell: l => (
            <span className="block whitespace-nowrap text-fg-muted">
              {formatBytes(l.period_bytes)} {periodText(period)}
              {period === '1m' ? null : <span className="block text-xs text-fg-subtle">{formatBytes(l.month_bytes)} in 30 days</span>}
            </span>
          ),
        },
      ]}
      rowActions={l =>
        l.stopped_at ?
          <Button size="sm" variant="ghost" disabled={change.isPending} onClick={() => set(l, false)}>
            Allow
          </Button>
        : <Button size="sm" variant="ghost" disabled={change.isPending} aria-label={`Stop ${nameOf(l, server)}`} onClick={() => void stop(l)}>
            Stop
          </Button>
      }
    />
  )
}

// What the quota leaves (sharing.max_share_bandwidth_volume). What is under way counts already: it was let in.
const Quota = ({ quota, period }: { quota: NonNullable<Overview['quota']>; period: string }) => {
  const taken = Math.min(1, (quota.volume - quota.left) / quota.volume)
  return (
    <div className="panel mb-5 px-4 py-3" data-testid="share-quota">
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-sm">
        <span className="font-medium text-fg">
          {taken >= 0.8 ? <StatusIcon tone={quota.left === 0 ? 'danger' : 'warn'} label={quota.left === 0 ? 'Used up' : 'Almost used up'} className="mr-1.5 inline size-4 align-[-3px]" /> : null}
          {formatBytes(quota.left)} left <span className="font-normal text-fg-muted">of {formatBytes(quota.volume)} {perPeriod(period)}</span>
        </span>
        <Link href="/settings/security#sharing" className="text-xs text-accent-text hover:underline">
          Change the quota
        </Link>
      </div>
      <Meter ratio={taken} tone={quota.left === 0 ? 'danger' : taken >= 0.8 ? 'warn' : 'accent'} label="Share quota used" />
      <p className="mt-2 text-xs text-fg-subtle tabular">
        {[`${formatBytes(quota.used)} went through`, quota.reserved ? `${formatBytes(quota.reserved)} kept for what is under way` : ''].filter(Boolean).join(', ')}
        {quota.left === 0 ? '. Nothing more starts for linked servers until there is room again.' : '.'}
      </p>
    </div>
  )
}

const ServerSection = ({ server, links, period, whole }: { server: Server; links: Shared[]; period: string; whole: boolean }) => {
  const off = useWsMutation('peer.proxy.set', {
    toPayload: (peer: string) => ({ peer, serve: false }),
    invalidates: [...PROXY.reads, 'peer.proxy.list'],
  })
  const stopAll = async () => {
    const ok = await confirm({
      title: `Stop everything of ${server.name}?`,
      description: `This server hands out none of its links and gifts any more, and what is being downloaded ends within seconds. You can switch it on again under Linked servers.`,
      confirmLabel: 'Stop all',
      tone: 'danger',
    })
    if (ok) off.mutate(server.node_id, { onError: error => notify.error(error, 'Could not switch it off') })
  }
  const open = links.filter(l => !l.stopped_at && !over(l)).length
  const running = links.reduce((sum, l) => sum + l.running, 0)
  return (
    <section aria-label={server.name} data-testid="shared-through-server">
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 className="font-medium text-fg">{server.name}</h3>
        <Badge tone={server.connected ? 'ok' : 'warn'} dot>
          {server.connected ? 'Connected' : 'Not connected'}
        </Badge>
        <span className="text-xs text-fg-subtle tabular">
          {[`${formatInt(open)} open`, running ? `${formatInt(running)} running` : '', whole ? amounts(server, period) : ''].filter(Boolean).join(' · ')}
        </span>
        {server.serving ?
          <Button size="sm" variant="ghost" className="ml-auto" loading={off.isPending} onClick={() => void stopAll()}>
            Stop all
          </Button>
        : null}
      </div>
      {server.serving ? null : <p className="mb-2 text-xs text-fg-subtle">Nothing is handed out for it now. These links stay stopped if that changes.</p>}
      {server.serving && !server.answered ? <StatusLine className="mb-2 text-xs">{server.name} doesn’t answer, so these are the links somebody has opened here, without their names. They open again as soon as it is back.</StatusLine> : null}
      {links.length ? <Links server={server} links={links} period={period} /> : <p className="panel px-4 py-3 text-sm text-fg-subtle">Nothing has been given to this server yet.</p>}
    </section>
  )
}

// Links and gifts of linked servers that this one hands out (Proxy Mirror), for its super admins. They belong to those servers: none is
// in a vault here. `only`: the ones of the page it is on. Nothing at all where nothing is handed out.
export const SharedThrough = ({ only, className }: { only?: 'links' | 'gifts'; className?: string }) => {
  const admin = useCan({ superAdmin: true })
  // Running downloads and their amounts move. Paused in hidden tabs.
  const query = useWs('peer.proxy.list', null, { enabled: admin, refetchInterval: 15_000, retry: false })
  const all = query.data
  if (!all) return null
  const servers = all.servers
    .map(server => ({ server, links: server.links.filter(l => !only || (l.kind === 'package') === (only === 'gifts')) }))
    .filter(({ server, links }) => links.length || (!only && server.serving))
  if (!servers.length) return null
  return (
    <section className={className ?? 'mt-8'} data-testid="shared-through">
      <h2 className="text-base font-semibold text-fg">Shared through this server</h2>
      <p className="mt-1 mb-4 max-w-prose text-sm text-fg-muted">
        {only === 'gifts' ? `${NAME.Many} of linked servers that open` : only === 'links' ? 'Links of linked servers that open' : `Links and ${NAME.many} of linked servers that open`} at an address of this one. The files pass through and nothing is kept
        here, so they are in none of your vaults.
      </p>
      {all.quota ? <Quota quota={all.quota} period={all.period} /> : null}
      <div className="space-y-6">
        {servers.map(({ server, links }) => (
          <ServerSection key={server.node_id} server={server} links={links} period={all.period} whole={!only} />
        ))}
      </div>
      {only ? null : <p className="mt-4 text-xs text-fg-subtle tabular">This server’s own links and {NAME.many}: {amounts(all.own, all.period)}.</p>}
    </section>
  )
}
