'use client'

import React from 'react'
import { formatInt, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { SheetContent } from '@/components/ui/Dialog'
import { DefinitionList } from '@/components/ui/Panel'
import { PauseIcon, PenIcon, PlayIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { usePackage, usePackageLink } from '@/features/packages/api'
import { ContentsList } from '@/features/packages/ContentsList'
import { CopyUrl } from '@/features/packages/CopyUrl'
import { STATE, toPackage, type PackageInfo } from '@/features/packages/model'
import { Since, tells } from '@/features/packages/Since'
import { hostOf } from '@/features/shares/linkAddress'
import { RefusedLine, TransferLine } from '@/features/transfers/TransferLine'

interface Props {
  pack: PackageInfo
  until: string
  // What is in the way of its link where it opens, and whether nobody can open it there.
  trouble: string | null
  cutOff: boolean
  onEdit: () => void
  onPause: () => void
  onResume: () => void
  onRepack: () => void
}

// One gift, opened from the list.
export const PackageDetails = ({ pack: p, until, trouble, cutOff, onEdit, onPause, onResume, onRepack }: Props) => {
  const link = usePackageLink(p.id, p.mine && !cutOff && (p.state === 'active' || p.state === 'paused')).data
  const now = usePackage(p.mine && tells(p) ? p.id : undefined).data
  return (
    <SheetContent
      width="max-w-lg"
      title={p.name}
      description={[p.recipient && `for ${p.recipient}`, p.sender && `from ${p.sender}`].filter(Boolean).join(', ')}
      footer={
        <>
          {p.state === 'active' ? (
            <Button variant="ghost" onClick={onPause}>
              <PauseIcon aria-hidden /> Pause
            </Button>
          ) : null}
          {p.state === 'paused' && p.mine ? (
            <Button variant="ghost" onClick={onResume}>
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
        {trouble ? (
          <p className="flex gap-2 rounded-control border border-warn-line bg-warn-soft px-3 py-2 text-xs text-warn">
            <TriangleExclamationIcon className="mt-px size-3.5 shrink-0 text-inherit" aria-hidden />
            <span>
              {trouble}
              {p.mine && p.through.problem !== 'away' ? ' You can let it open somewhere else under Change.' : ''}
            </span>
          </p>
        ) : null}
        <Since pack={now ? toPackage(now.package) : p} lists={now} onRepack={onRepack} />
        <DefinitionList
          items={[
            ['State', <Badge key="s" tone={STATE[p.state].tone} dot>{STATE[p.state].label}</Badge>],
            ['Active until', until || '—'],
            ['Who can open it', p.emails.length ? `${p.emails.join(', ')}, with a code by email` : 'Anyone with the link'],
            ...(p.through.address || p.through.node_id ? [['Opens at', p.through.address ? `${hostOf(p.through.address)}${p.through.node_id ? ` (${p.through.name})` : ''}` : p.through.name] as [React.ReactNode, React.ReactNode]] : []),
            ...(p.mine ? [] : [['Sent by', p.owner] as [React.ReactNode, React.ReactNode]]),
            ['Downloads', p.downloads ? `${formatInt(p.downloads)}, last ${formatRelative(p.lastDownload)}` : `None yet${p.opens ? `, opened ${formatInt(p.opens)} times` : ''}`],
            ...(p.transfers.latest ? [['Latest download', <TransferLine key="t" id={p.id} name={p.name} transfers={p.transfers} />] as [React.ReactNode, React.ReactNode]] : []),
          ]}
        />
        <RefusedLine transfers={p.transfers} server={p.through.name} />
        {p.mine ? <ContentsList pack={p} /> : null}
      </div>
    </SheetContent>
  )
}
