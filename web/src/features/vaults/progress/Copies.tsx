'use client'

import React, { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { useWs, wsKey } from '@/lib/query'
import { useHelloCapability } from '@/lib/hello'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { formatBytes, formatInt } from '@/lib/format'
import { toneClasses } from '@/lib/tone'
import { cn } from '@/util/cn'
import { useVaultProgress } from '@/features/vaults/progress/push'
import { Bar, copyTitle, Swatch, useNow } from '@/features/vaults/progress/parts'
import {
  evidence,
  files,
  heldBar,
  heldPercent,
  lacking,
  lastFullSync,
  nextText,
  PROGRESS_CAPABILITY,
  reasonLabel,
  reasonTone,
  showsRound,
  type RemoteParity,
  type RemoteProgress,
} from '@/features/vaults/progress/model'

const PAGE = 50

// How complete each bucket's copy of the vault is, what says so, and what is missing. Asking costs no request to any
// provider: the server answers from its records.
const Copies = ({ vaultId }: { vaultId: number }) => {
  const capable = useHelloCapability(PROGRESS_CAPABILITY)
  const { query: progress } = useVaultProgress(vaultId)
  const remotes = progress.data?.vault?.remotes
  const moving = remotes?.some(r => showsRound(r.running)) ?? false
  const parity = useWs('sync.parity.get', { vault_id: vaultId }, {
    enabled: capable,
    retry: false,
    refetchInterval: moving ? 10_000 : 60_000,
  })
  const now = useNow(true)
  if (!capable) return null
  const skew = progress.data ? progress.data.now - progress.dataUpdatedAt / 1000 : 0
  const several = (parity.data?.remotes.length ?? 0) > 1
  return (
    <Panel
      title={several ? 'Copies of this vault' : 'The copy of this vault'}
      description={parity.data && !parity.data.whole_vault ? 'Counts the files you can see.' : undefined}>
      {parity.isPending ?
        <div className="skeleton h-20" />
      : parity.error || !parity.data ?
        <InlineError error={parity.error} />
      : <>
          <ul className="-mt-1 divide-y divide-line/60" data-testid="sync-copies">
            {parity.data.remotes.map(copy => (
              <Copy
                key={copy.remote_id}
                vaultId={vaultId}
                copy={copy}
                live={remotes?.find(r => r.remote_id === copy.remote_id)}
                namesHidden={parity.data.names_hidden}
                skew={skew}
                now={now}
              />
            ))}
          </ul>
          <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-fg-subtle">
            <span>
              <Swatch fill="ok" />
              The provider confirms it
            </span>
            <span>
              <Swatch fill="records" />
              Only this server’s records say so
            </span>
          </p>
        </>
      }
    </Panel>
  )
}

const Copy = ({
  vaultId,
  copy,
  live,
  namesHidden,
  skew,
  now,
}: {
  vaultId: number
  copy: RemoteParity
  live: RemoteProgress | undefined
  namesHidden: boolean
  skew: number
  now: number
}) => {
  const [open, setOpen] = useState(false)
  const percent = heldPercent(copy)
  const bar = heldBar(copy)
  const missing = lacking(copy)
  return (
    <li className="py-3.5">
      <div className="grid items-start gap-x-6 gap-y-2 md:grid-cols-[minmax(0,1fr)_minmax(0,1.7fr)_9rem]">
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-fg">{copyTitle(copy)}</p>
          {copy.bucket ? <p className="truncate font-mono text-xs text-fg-subtle">{copy.bucket}</p> : null}
          <p className="mt-0.5 text-xs text-fg-subtle">{lastFullSync(copy, now)}</p>
        </div>
        <div className="min-w-0 md:pt-1.5">
          <Bar
            label={`${copyTitle(copy)} holds`}
            text={`${formatInt(copy.held.files)} of ${files(copy.all.files)}`}
            parts={[
              { percent: bar.confirmed, fill: 'ok' },
              { percent: bar.records, fill: 'records' },
            ]}
          />
          <ul className="mt-1.5 space-y-0.5 text-xs text-fg-subtle">
            {evidence(copy, now).map(line => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </div>
        <div className="text-sm tabular md:text-right">
          <p className="font-medium text-fg">{copy.all.files === 0 ? 'No files yet' : missing ? `${formatInt(copy.held.files)} of ${files(copy.all.files)}` : `All ${files(copy.all.files)}`}</p>
          <p className={cn('text-xs', missing ? 'text-fg-muted' : 'text-ok')}>
            {missing ? `${Math.floor(percent)}%, ${formatBytes(copy.all.bytes - copy.held.bytes)} missing` : formatBytes(copy.all.bytes)}
          </p>
        </div>
      </div>
      {copy.missing.length ?
        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          {copy.missing.map(m => (
            <Badge key={m.reason} tone={reasonTone(m.reason)} title={formatBytes(m.bytes)}>
              {formatInt(m.files)} {reasonLabel(m.reason)}
            </Badge>
          ))}
          {namesHidden ? null : (
            <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
              {open ? 'Hide the list' : 'Show which'}
            </Button>
          )}
        </div>
      : null}
      {live && !showsRound(live.running) ? <p className="mt-2 text-xs text-fg-subtle">{live.running ? 'Comparing with the bucket now' : nextText(live.next, live.state, skew, now)}</p> : null}
      {open && copy.missing.length ? <MissingFiles vaultId={vaultId} remoteId={copy.remote_id} /> : null}
    </li>
  )
}

const MissingFiles = ({ vaultId, remoteId }: { vaultId: number; remoteId: number }) => {
  const list = useInfiniteQuery({
    queryKey: [...wsKey('sync.parity.missing', { vault_id: vaultId, remote_id: remoteId }), 'pages'],
    queryFn: ({ pageParam, signal }) =>
      api.send('sync.parity.missing', { vault_id: vaultId, remote_id: remoteId, offset: pageParam, limit: PAGE }, { signal }),
    initialPageParam: 0,
    getNextPageParam: last => (last.offset + last.files.length < last.total && last.files.length ? last.offset + last.files.length : undefined),
    refetchInterval: 15_000,
    retry: false,
  })
  const rows = list.data?.pages.flatMap(p => p.files) ?? []
  const total = list.data?.pages[0]?.total ?? 0
  return (
    <div className="mt-2.5 rounded-control border border-line" data-testid="missing-files">
      {list.isPending ?
        <div className="skeleton h-16" />
      : list.error ?
        <div className="p-3">
          <InlineError error={list.error} />
        </div>
      : rows.length === 0 ?
        <p className="px-3 py-2.5 text-sm text-fg-subtle">None that you can see.</p>
      : <>
          <ul className="max-h-80 divide-y divide-line/60 overflow-y-auto">
            {rows.map(f => (
              <li key={f.file_id} className="px-3 py-2 text-sm">
                <div className="flex items-baseline justify-between gap-4">
                  <span className="min-w-0 truncate text-fg" title={f.path}>
                    {f.path}
                  </span>
                  <span className="shrink-0 text-xs text-fg-subtle tabular">{formatBytes(f.bytes)}</span>
                </div>
                <p className={cn('text-xs', toneClasses[reasonTone(f.reason)].text)}>
                  {reasonLabel(f.reason)}
                  {f.error ? <span className="text-fg-subtle">: {f.error}</span> : null}
                </p>
              </li>
            ))}
          </ul>
          {list.hasNextPage ?
            <div className="flex items-center justify-between gap-3 border-t border-line/60 px-3 py-2 text-xs text-fg-subtle">
              <span>
                {formatInt(rows.length)} of {formatInt(total)}
              </span>
              <Button size="sm" variant="ghost" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
                Show more
              </Button>
            </div>
          : null}
        </>
      }
    </div>
  )
}

export default Copies
