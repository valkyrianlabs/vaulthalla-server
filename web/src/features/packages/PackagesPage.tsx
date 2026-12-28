'use client'

import React, { useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { cn } from '@/util/cn'
import { formatBytes, formatDate, formatInt, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { DataTable } from '@/components/ui/DataTable'
import { Dialog, SheetContent } from '@/components/ui/Dialog'
import { DropdownMenu, type MenuEntry } from '@/components/ui/Menu'
import { DefinitionList, PageHeader } from '@/components/ui/Panel'
import { EmptyState, QueryState } from '@/components/ui/State'
import { Segmented } from '@/components/ui/Tabs'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import {
  ArrowsRotateIcon, BanIcon, FileZipperIcon, CalendarClockIcon, CopyIcon, EllipsisIcon, EnvelopeIcon, GiftIcon, PauseIcon, PenIcon, PlayIcon, PlusIcon, TrashIcon, TriangleExclamationIcon,
} from '@/components/ui/icons'
import { ContentsList } from '@/features/packages/ContentsList'
import { CopyUrl } from '@/features/packages/CopyUrl'
import { NAME, THROUGH_SERVER } from '@/features/packages/name'
import { STATE, toPackage, type PackageInfo } from '@/features/packages/model'
import { Since, sinceText, tells } from '@/features/packages/Since'
import { countFiles } from '@/features/packages/selection'
import { sharingNotice, useSharingPolicy } from '@/features/shares/policy'
import { TransferLine } from '@/features/transfers/TransferLine'
import { packageAction, packageUrl, repack, replaceLink, usePackage, usePackageLink, usePackages } from '@/features/packages/api'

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
                        {isCutOff(p) ? (
                          <span title={p.viaDenied ? `It may not be sent through ${p.via?.name} any more` : `${p.via?.name} doesn’t hand it out at the moment`}>
                            <TriangleExclamationIcon className="size-3.5 text-warn" aria-label="Its link doesn’t work at the moment" />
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
      <Dialog open={Boolean(detail)} onOpenChange={open => !open && setOpened(null)}>
        {detail ? <Details pack={detail} onEdit={() => router.push(`${NAME.href}/${detail.id}`)} /> : null}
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

// Given to a linked server that doesn't hand out packages at the moment, or whose sender may not send that way any more:
// nobody can open it there.
const isCutOff = (p: PackageInfo) => Boolean(p.via && (!p.via.url || p.viaDenied)) && p.state !== 'ended'

const Details = ({ pack: p, onEdit }: { pack: PackageInfo; onEdit: () => void }) => {
  const link = usePackageLink(p.id, p.mine && !isCutOff(p) && (p.state === 'active' || p.state === 'paused')).data
  const now = usePackage(p.mine && tells(p) ? p.id : undefined).data
  return (
    <SheetContent
      width="max-w-lg"
      title={p.name}
      description={[p.recipient && `for ${p.recipient}`, p.sender && `from ${p.sender}`].filter(Boolean).join(', ')}
      footer={
        <>
          {p.state === 'active' ? (
            <Button variant="ghost" onClick={() => void pause(p)}>
              <PauseIcon aria-hidden /> Pause
            </Button>
          ) : null}
          {p.state === 'paused' && p.mine ? (
            <Button variant="ghost" onClick={() => void resume(p)}>
              <PlayIcon aria-hidden /> Resume
            </Button>
          ) : null}
          {p.state === 'ended' || !p.mine ? null : (
            <Button onClick={onEdit}>
              <PenIcon aria-hidden /> {p.state === 'draft' ? 'Continue' : 'Change'}
            </Button>
          )}
        </>
      }>
      <div className="space-y-5">
        {link ? <CopyUrl url={link} /> : null}
        {isCutOff(p) ? (
          <p className="flex gap-2 rounded-control border border-warn-line bg-warn-soft px-3 py-2 text-xs text-warn">
            <TriangleExclamationIcon className="mt-px size-3.5 shrink-0 text-inherit" aria-hidden />
            {p.viaDenied ?
              `${p.mine ? 'You' : p.owner} may not send files of this vault through ${p.via?.name} any more, so the link doesn’t work. ${p.mine ? `Let it open at this server under Change, or ask an admin for the permission “${THROUGH_SERVER}”.` : ''}`
            : `${p.via?.name} doesn’t hand out ${NAME.many} of this server at the moment, so the link doesn’t work. Choose where it opens under Change, or ask an admin to switch it on again.`}
          </p>
        ) : null}
        <Since pack={now ? toPackage(now.package) : p} lists={now} onRepack={() => void again(p)} />
        <DefinitionList
          items={[
            ['State', <Badge key="s" tone={STATE[p.state].tone} dot>{STATE[p.state].label}</Badge>],
            ['Active until', untilText(p) || '—'],
            ['Who can open it', p.emails.length ? `${p.emails.join(', ')}, with a code by email` : 'Anyone with the link'],
            ...(p.via ? [['Link opens at', p.via.url ? `${p.via.name} (${new URL(p.via.url).host})` : p.via.name] as [React.ReactNode, React.ReactNode]] : []),
            ...(p.mine ? [] : [['Sent by', p.owner] as [React.ReactNode, React.ReactNode]]),
            ['Downloads', p.downloads ? `${formatInt(p.downloads)}, last ${formatRelative(p.lastDownload)}` : `None yet${p.opens ? `, opened ${formatInt(p.opens)} times` : ''}`],
            ...(p.transfers.latest ? [['Latest download', <TransferLine key="t" id={p.id} name={p.name} transfers={p.transfers} />] as [React.ReactNode, React.ReactNode]] : []),
          ]}
        />
        {p.mine ? <ContentsList pack={p} /> : null}
      </div>
    </SheetContent>
  )
}
