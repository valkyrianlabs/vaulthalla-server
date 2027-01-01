'use client'

import React, { useEffect, useRef, useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api } from '@/lib/session'
import { useWs, wsKey } from '@/lib/query'
import { isAway } from '@/lib/ws/errors'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { formatBytes, formatInt } from '@/lib/format'
import { toneClasses } from '@/lib/tone'
import { cn } from '@/util/cn'
import { useVaultProgress } from '@/features/vaults/progress/push'
import { Bar, copyTitle, Swatch, useNow, VaultLink } from '@/features/vaults/progress/parts'
import {
  evidence,
  files,
  heldBar,
  heldPercent,
  lacking,
  lastFailure,
  lastFullSync,
  nextText,
  reasonLabel,
  reasonTone,
  showsRound,
  undone,
  type RemoteParity,
  type RemoteProgress,
} from '@/features/vaults/progress/model'

const PAGE = 50

// How complete each bucket's copy of the vault is, what says so, and what is missing. Asking costs no request to any
// provider: the server answers from its records.
const useCopies = (vaultId: number) => {
  const { capable, query: progress } = useVaultProgress(vaultId)
  const remotes = progress.data?.vault?.remotes
  const moving = remotes?.some(r => showsRound(r.running)) ?? false
  const parity = useWs('sync.parity.get', { vault_id: vaultId }, {
    enabled: capable,
    retry: false,
    refetchInterval: moving ? 10_000 : 60_000,
  })
  // A round that began or ended changed what the copies hold: "All 15 files" isn't left standing until the next poll.
  const rounds = remotes?.map(r => `${r.running?.run ?? ''}/${r.last?.run ?? ''}`).join()
  const was = useRef(rounds)
  const { refetch } = parity
  useEffect(() => {
    if (was.current !== undefined && rounds !== undefined && was.current !== rounds) void refetch({ cancelRefetch: false })
    was.current = rounds
  }, [rounds, refetch])
  return { capable, parity, remotes, skew: progress.data ? progress.data.now - progress.dataUpdatedAt / 1000 : 0 }
}

// The panel on the vault's own tab.
const Copies = ({ vaultId }: { vaultId: number }) => {
  const { capable, parity } = useCopies(vaultId)
  if (!capable) return null
  const several = (parity.data?.remotes.length ?? 0) > 1
  return (
    <Panel
      title={several ? 'Copies of this vault' : 'The copy of this vault'}
      description={parity.data && !parity.data.whole_vault ? 'Counts the files you can see.' : undefined}>
      <div data-testid="sync-copies">
        <VaultCopies vaultId={vaultId} />
      </div>
      {parity.data ? <CopiesKey /> : null}
    </Panel>
  )
}

// `vaultName`: in a list of several vaults, each copy says whose it is.
export const VaultCopies = ({ vaultId, vaultName }: { vaultId: number; vaultName?: string }) => {
  const { parity, remotes, skew } = useCopies(vaultId)
  const now = useNow(true)
  const whose = vaultName === undefined ? undefined : <VaultLink id={vaultId} name={vaultName} />
  if (parity.isPending) return <div className="skeleton my-3 h-20" />
  // While the server is away, what it said last stays readable.
  if (!parity.data || (parity.error && !isAway(parity.error)))
    return (
      <div className="space-y-2 py-3.5 text-sm">
        {whose ? <p className="font-medium text-fg">{whose}</p> : null}
        <InlineError error={parity.error} />
      </div>
    )
  return (
    <ul className="divide-y divide-line/60">
      {parity.data.remotes.map(copy => (
        <Copy
          key={copy.remote_id}
          vaultId={vaultId}
          whose={whose}
          copy={copy}
          live={remotes?.find(r => r.remote_id === copy.remote_id)}
          partial={!!whose && !parity.data.whole_vault}
          namesHidden={parity.data.names_hidden}
          skew={skew}
          now={now}
        />
      ))}
    </ul>
  )
}

export const CopiesKey = () => (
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
)

const Copy = ({
  vaultId,
  whose,
  copy,
  live,
  partial,
  namesHidden,
  skew,
  now,
}: {
  vaultId: number
  whose?: React.ReactNode
  copy: RemoteParity
  live: RemoteProgress | undefined
  partial: boolean
  namesHidden: boolean
  skew: number
  now: number
}) => {
  const [open, setOpen] = useState(false)
  const percent = heldPercent(copy)
  const bar = heldBar(copy)
  const missing = lacking(copy)
  const failure = lastFailure(live)
  return (
    <li className="py-3.5">
      <div className="grid items-start gap-x-6 gap-y-2 md:grid-cols-[minmax(0,1fr)_minmax(0,1.7fr)_9rem]">
        <div className="min-w-0">
          <p className={cn('text-sm font-medium text-fg', !whose && 'truncate')}>
            {whose ? (
              <>
                {whose} <span className="font-normal text-fg-muted">to {copyTitle(copy)}</span>
              </>
            ) : (
              copyTitle(copy)
            )}
          </p>
          {copy.bucket ? <p className="truncate font-mono text-xs text-fg-subtle">{copy.bucket}</p> : null}
          <p className="mt-0.5 text-xs text-fg-subtle">{lastFullSync(copy, now)}</p>
          {live && !showsRound(live.running) ? <p className="text-xs text-fg-subtle">{live.running ? 'Comparing with the bucket now' : nextText(live.next, live.state, skew, now)}</p> : null}
          {partial ? <p className="text-xs text-fg-subtle">Counts the files you can see.</p> : null}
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
            {undone(copy) ? <li>{undone(copy)}</li> : null}
          </ul>
        </div>
        <div className="text-sm tabular md:text-right">
          <p className="font-medium text-fg">{copy.all.files === 0 ? 'No files yet' : missing ? `${formatInt(copy.held.files)} of ${files(copy.all.files)}` : `All ${files(copy.all.files)}`}</p>
          <p className={cn('text-xs', missing ? 'text-fg-muted' : 'text-ok')}>
            {missing ? `${Math.floor(percent)}%, ${formatBytes(copy.all.bytes - copy.held.bytes)} missing` : formatBytes(copy.all.bytes)}
          </p>
        </div>
      </div>
      {failure ? <p className="mt-2 text-sm break-words text-danger">{failure}</p> : null}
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
