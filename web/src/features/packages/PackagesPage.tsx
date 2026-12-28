'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { cn } from '@/util/cn'
import { formatBytes, formatDate, formatInt, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { DataTable } from '@/components/ui/DataTable'
import { Dialog } from '@/components/ui/Dialog'
import { DropdownMenu, type MenuEntry } from '@/components/ui/Menu'
import { PageHeader } from '@/components/ui/Panel'
import { EmptyState, QueryState } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import {
  ArrowsRotateIcon, BanIcon, FileZipperIcon, CalendarClockIcon, CopyIcon, EllipsisIcon, EnvelopeIcon, GiftIcon, PauseIcon, PenIcon, PlayIcon, PlusIcon, TrashIcon, TriangleExclamationIcon,
} from '@/components/ui/icons'
import { NAME } from '@/features/packages/name'
import { STATE, type PackageInfo } from '@/features/packages/model'
import { sinceText, tells } from '@/features/packages/Since'
import { countFiles } from '@/features/packages/selection'
import { sharingNotice, useSharingPolicy } from '@/features/shares/policy'
import { RefusedLine, TransferLine } from '@/features/transfers/TransferLine'
import { packageAction, packageUrl, repack, replaceLink, usePackages } from '@/features/packages/api'

// Only once one is opened, so the list doesn't wait for it.
const PackageDetails = dynamic(() => import('@/features/packages/PackageDetails').then(m => m.PackageDetails), { ssr: false })
const SharedThrough = dynamic(() => import('@/features/peers/SharedThrough').then(m => m.SharedThrough), { ssr: false })

type Shown = 'all' | 'live' | 'over'
const LIVE = new Set(['draft', 'active', 'paused'])

const untilText = (p: PackageInfo) =>
  p.state === 'ended' || p.state === 'draft' ? '' : p.until ? formatDate(p.until) : 'Until it is ended'

export const PackagesPage = () => {
  const packages = usePackages()
  const router = useRouter()
  const [shown, setShown] = useState<Shown>('all')
  const [opened, setOpened] = useState<string | null>(null)
  const notice = sharingNotice(useSharingPolicy())
  const list = packages.data ?? []
  const detail = list.find(p => p.id === opened)

  return (
    <>
      <PageHeader
        title={NAME.Many}
        description={`Pick files and folders, wrap them up and send one link. Whoever gets it downloads everything in one go, and sees nothing else of your vault.`}
        actions={
          <Button asChild variant="primary">
            <Link href={`${NAME.href}/new`}>
              <PlusIcon aria-hidden /> New {NAME.one}
            </Link>
          </Button>
        }
      />
      {notice ? <p className="mb-4 rounded-control border border-warn-line bg-warn-soft px-3 py-2 text-xs text-warn">{notice}</p> : null}
      <QueryState query={packages}>
        {rows =>
          rows.length ? (
            <DataTable
              rows={rows.filter(p => shown === 'all' || LIVE.has(p.state) === (shown === 'live'))}
              rowKey={p => p.id}
              onRowClick={p => setOpened(p.id)}
              filter={(p, q) => `${p.name} ${p.recipient} ${p.contents.map(c => c.name).join(' ')}`.toLowerCase().includes(q)}
              filterPlaceholder="Search by name, person or file"
              toolbar={
                <Segmented<Shown>
                  label="Show"
                  value={shown}
                  onChange={setShown}
                  options={[
                    { value: 'all', label: 'All' },
                    { value: 'live', label: 'Open' },
                    { value: 'over', label: 'Closed' },
                  ]}
                />
              }
              initialSort={{ key: 'created', dir: 'desc' }}
              columns={[
                {
                  key: 'name',
                  header: NAME.One,
                  sortValue: p => p.name,
                  className: 'py-2.5',
                  cell: p => (
                    <button type="button" onClick={() => setOpened(p.id)} className="flex max-w-[22rem] items-center gap-3 text-left">
                      <GiftIcon className={cn('size-4 shrink-0', !LIVE.has(p.state) && 'text-fg-faint')} aria-hidden />
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-fg">{p.name}</span>
                        <span className="block truncate text-xs text-fg-subtle">{[p.recipient ? `for ${p.recipient}` : 'for anyone with the link', p.mine ? '' : `by ${p.owner}`].filter(Boolean).join(', ')}</span>
                      </span>
                    </button>
                  ),
                },
                {
                  key: 'state',
                  header: 'State',
                  sortValue: p => p.state,
                  cell: p => (
                    <span className="block">
                      <span className="inline-flex items-center gap-2 max-sm:flex-col max-sm:items-start max-sm:gap-1">
                        <Badge tone={STATE[p.state].tone} dot>
                          {STATE[p.state].label}
                        </Badge>
                        {p.missing && tells(p) ? <Badge tone="warn">Incomplete</Badge> : null}
                        {p.emails.length ? (
                          <span title={`Email code: ${p.emails.join(', ')}`}>
                            <EnvelopeIcon className="size-3.5 text-fg-subtle" aria-label="Confirmed by email" />
                          </span>
                        ) : null}
                        {troubleOf(p) ? (
                          <span title={troubleOf(p) ?? undefined}>
                            <TriangleExclamationIcon className="size-3.5 text-warn" aria-label={isCutOff(p) ? 'Its link doesn’t work at the moment' : 'Its link may not open'} />
                          </span>
                        ) : null}
                      </span>
                      {sinceText(p) ? (
                        <span className={cn('mt-1 block text-xs max-sm:max-w-24 sm:whitespace-nowrap', p.missing ? 'text-warn' : 'text-fg-subtle')} title="Files, since it was wrapped">
                          {sinceText(p)}
                        </span>
                      ) : null}
                    </span>
                  ),
                },
                {
                  key: 'inside',
                  header: 'Inside',
                  hideBelow: 'md',
                  sortValue: p => p.size,
                  cell: p => !p.mine ? null : (
                    <span className="block max-w-72">
                      <span className="block truncate text-fg-muted tabular">
                        {countFiles(p.files)} · {formatBytes(p.size)}
                      </span>
                      <span className="block truncate text-xs text-fg-subtle">{p.contents.map(c => c.name).join(', ')}</span>
                    </span>
                  ),
                },
                {
                  key: 'downloads',
                  header: 'Downloads',
                  hideBelow: 'sm',
                  sortValue: p => p.downloads,
                  className: 'tabular',
                  cell: p => (
                    <span className="block max-w-64 text-fg-muted" title={`Opened ${formatInt(p.opens)} times`}>
                      {p.state === 'draft' ? '' : p.downloads ? formatInt(p.downloads) : <span className="text-fg-subtle">Not yet</span>}
                      <TransferLine id={p.id} name={p.name} transfers={p.transfers} />
                      {p.state === 'active' ? <RefusedLine transfers={p.transfers} server={p.through.name} /> : null}
                    </span>
                  ),
                },
                { key: 'created', header: 'Made', hideBelow: 'lg', sortValue: p => p.created, cell: p => <span className="whitespace-nowrap text-fg-muted">{formatRelative(p.created)}</span> },
                { key: 'until', header: 'Active until', hideBelow: 'lg', sortValue: p => p.until ?? '9999', cell: p => <span className="whitespace-nowrap text-fg-muted">{untilText(p)}</span> },
              ]}
              rowActions={p => (
                <DropdownMenu
                  label={`Actions for ${p.name}`}
                  entries={actionsOf(p, () => router.push(`${NAME.href}/${p.id}`))}
                  trigger={
                    <button type="button" aria-label={`Actions for ${p.name}`} className="grid size-8 place-items-center rounded-md text-fg-subtle hover:bg-surface-3 hover:text-fg">
                      <EllipsisIcon className="size-4" aria-hidden />
                    </button>
                  }
                />
              )}
            />
          ) : (
            <EmptyState
              className="panel"
              icon={GiftIcon}
              title={`No ${NAME.many} yet`}
              description="Pick a few files or whole folders for one person. They get a page with a single download, and nothing is copied or stored twice."
              action={
                <Button asChild variant="primary">
                  <Link href={`${NAME.href}/new`}>
                    <PlusIcon aria-hidden /> Make the first one
                  </Link>
                </Button>
              }
            />
          )
        }
      </QueryState>
      <SharedThrough only="gifts" />
      <Dialog open={Boolean(detail)} onOpenChange={open => !open && setOpened(null)}>
        {detail ? (
          <PackageDetails
            pack={detail}
            until={untilText(detail)}
            trouble={troubleOf(detail)}
            cutOff={isCutOff(detail)}
            onEdit={() => router.push(`${NAME.href}/${detail.id}`)}
            onPause={() => void pause(detail)}
            onResume={() => void resume(detail)}
            onRepack={() => void again(detail)}
          />
        ) : null}
      </Dialog>
    </>
  )
}

// A click that may fail: the list says what is true either way.
const run = (work: Promise<unknown>, failed: string) => work.catch(error => notify.error(error, failed))

const actionsOf = (p: PackageInfo, edit: () => void): MenuEntry[] => {
  const live = p.state === 'active' || p.state === 'paused' || p.state === 'expired'
  const mine = p.mine && p.state !== 'ended'
  return [
    ...(live && p.mine ? [{ key: 'copy', label: 'Copy link', icon: CopyIcon, onSelect: () => void copy(p) }] : []),
    ...(mine ? [{ key: 'edit', label: p.state === 'draft' ? 'Continue' : 'Change contents or details…', icon: PenIcon, onSelect: edit }] : []),
    ...(live && p.mine ? [{ key: 'extend', label: p.state === 'expired' ? 'Open it again…' : 'Extend…', icon: CalendarClockIcon, onSelect: edit }, { key: 'repack', label: 'Pack it again…', icon: FileZipperIcon, onSelect: () => void again(p) }] : []),
    ...(p.state === 'active' ? [{ key: 'pause', label: 'Pause', icon: PauseIcon, onSelect: () => void pause(p) }] : []),
    ...(p.state === 'paused' && p.mine ? [{ key: 'resume', label: 'Resume', icon: PlayIcon, onSelect: () => void resume(p) }] : []),
    ...(live && p.mine ? [{ key: 'replace', label: 'Replace link…', icon: ArrowsRotateIcon, onSelect: () => void replace(p) }] : []),
    ...(live ? [{ key: 'end', label: 'End it…', icon: BanIcon, danger: true, onSelect: () => void end(p) }] : [{ key: 'delete', label: 'Delete…', icon: TrashIcon, danger: true, onSelect: () => void remove(p) }]),
  ]
}

const pause = (p: PackageInfo) => run(packageAction(p.id, 'package.pause'), 'Could not pause it')
const resume = (p: PackageInfo) => run(packageAction(p.id, 'package.resume'), 'Could not resume it')
const copy = (p: PackageInfo) =>
  run(
    packageUrl(p.id)
      .then(url => navigator.clipboard.writeText(url))
      .then(() => notify.success('Link copied')),
    'Could not copy the link',
  )
const again = async (p: PackageInfo) => {
  if (await confirm({ title: 'Pack it again?', description: 'It gets what you picked as it is in the vault now: new files come in, deleted ones are left out. The link stays the same; a download that is running has to start over.', confirmLabel: 'Pack again', tone: 'primary' }))
    await run(
      repack(p.id).then(() => notify.success('Packed again')),
      'Could not pack it again',
    )
}
const replace = async (p: PackageInfo) => {
  if (await confirm({ title: 'Replace the link?', description: 'The link you sent stops working at once. You get a new one to send.', confirmLabel: 'Replace link' }))
    await run(
      replaceLink(p.id)
        .then(url => navigator.clipboard.writeText(url))
        .then(() => notify.success('New link copied')),
      'Could not replace the link',
    )
}
const end = async (p: PackageInfo) => {
  if (await confirm({ title: `End “${p.name}”?`, description: 'The link stops working for good, also for a download that is running. The files stay where they are.', confirmLabel: 'End it', tone: 'danger' }))
    await run(packageAction(p.id, 'package.end'), 'Could not end it')
}
const remove = async (p: PackageInfo) => {
  if (await confirm({ title: `Delete “${p.name}”?`, description: `It leaves this list. The files stay where they are.`, confirmLabel: 'Delete', tone: 'danger' }))
    await run(packageAction(p.id, 'package.delete'), 'Could not delete it')
}

// What is in the way of its link where it opens, for whoever sent it.
const troubleOf = (p: PackageInfo) => (p.state === 'ended' ? null : p.through.message)
// Nobody can open it there: not until something is changed. A server that is away comes back, and an address that was taken off the
// list may still lead here.
const isCutOff = (p: PackageInfo) => Boolean(troubleOf(p)) && p.through.problem !== 'away' && p.through.problem !== 'address_gone'
