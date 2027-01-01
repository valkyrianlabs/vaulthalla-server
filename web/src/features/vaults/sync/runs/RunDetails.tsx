'use client'

// One sync run, whole. The strip may not have it (a link to an older one): then it is asked for.

import React from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Notice } from '@/components/ui/Notice'
import { DefinitionList } from '@/components/ui/Panel'
import { InlineError, Loading } from '@/components/ui/State'
import { failureOf, kindText } from '@/features/health/failure'
import { FailureSaid } from '@/features/health/FailureSaid'
import { formatBytes, formatDateTime, formatInt } from '@/lib/format'
import type { VaultDetail } from '@/features/vaults/model'
import { cutShort, lastSign, lengthText, reasonOf, RUN_TONE, RUN_WORD, runState, triggerText, uncounted, type SyncRun } from '@/features/vaults/sync/runs/model'
import { RUN_ICON } from '@/features/vaults/sync/runs/icons'
import { hasSeveralBuckets } from '@/models/vaultBuckets'

const Body = ({ run, vault, now }: { run: SyncRun; vault: VaultDetail; now: number }) => {
  const state = runState(run, now)
  const reason = reasonOf(run)
  const failure = failureOf(run.failure)
  // Of one kind, it is what the run itself says.
  const kinds = run.failed_operations ?? []
  const several = kinds.length > 1 || (kinds.length === 1 && kinds[0].failure.code !== failure?.code)
  const remote = hasSeveralBuckets(vault) ? vault.remotes?.find(r => r.id === run.remote_id) : undefined
  const ended = run.ended_at !== null && !cutShort(run)
  const rows: [React.ReactNode, React.ReactNode][] = [
    ['Started', `${formatDateTime(run.started_at)}, ${triggerText(run)}`],
    ended ? ['Ended', formatDateTime(run.ended_at)] : ['Last sign of life', formatDateTime(lastSign(run))],
    ...(ended || state === 'running' ? ([['Duration', lengthText(run, now)]] as [string, string | null][]) : []),
    ...(remote ? ([['Bucket', remote.bucket]] as [string, string][]) : []),
    ...(uncounted(run) ?
      ([['Operations', state === 'running' || state === 'pending' ? 'counted when it ends' : 'not counted: the run was stopped']] as [string, string][])
    : ([
        ['Operations', `${formatInt(run.num_ops_total)}${run.num_failed_ops ? `, ${formatInt(run.num_failed_ops)} failed` : ''}`],
        ['Sent', formatBytes(run.bytes_up)],
        ['Received', formatBytes(run.bytes_down)],
      ] as [string, string][])),
    [
      'Conflicts',
      run.num_conflicts ? (
        <>
          {formatInt(run.num_conflicts)}{' '}
          <Link href="/sync-conflicts" className="ml-1 text-accent-text hover:underline">
            Open sync conflicts
          </Link>
        </>
      ) : (
        '0'
      ),
    ],
    ...(run.error_code && run.error_code !== reason ? ([['Error code', run.error_code]] as [string, string][]) : []),
    ['Run', <span key="run" className="font-mono text-xs break-all select-all">{run.run_uuid}</span>],
  ]
  return (
    <div className="space-y-4">
      {reason || failure ? (
        <Notice tone={state === 'error' || state === 'stalled' ? 'danger' : 'info'}>
          {failure ? <FailureSaid failure={failure} line={reason} /> : <p className="break-words">{reason}</p>}
        </Notice>
      ) : null}
      {several ? (
        <ul aria-label="What failed" className="divide-y divide-line border-y border-line text-sm" data-testid="sync-run-failed">
          {kinds.map((kind, i) => (
            <li key={i} className="flex gap-3 py-2">
              <span className="shrink-0 text-fg-muted tabular">{kindText(kind)}</span>
              <span className="min-w-0 break-words">{kind.failure.words}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {state === 'silent' ? <p className="text-sm text-fg-muted">This run never said that it ended. The server most likely stopped in the middle of it.</p> : null}
      <DefinitionList items={rows} />
    </div>
  )
}

export default function RunDetails({ id, vault, known, now, onClose }: { id: number; vault: VaultDetail; known: SyncRun | undefined; now: number; onClose: () => void }) {
  const asked = useWs(
    'stats.vault.sync.runs',
    { vault_id: vault.id, limit: 1, before_id: id + 1 },
    { enabled: known === undefined, retry: false, select: data => data.stats.runs.find(run => run.id === id) ?? null },
  )
  const run = known ?? asked.data
  const state = run ? runState(run, now) : null
  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        title={
          <span className="flex flex-wrap items-center gap-2.5">
            Sync run
            {state ? (
              <Badge tone={RUN_TONE[state]} icon={RUN_ICON[state]}>
                {RUN_WORD[state]}
              </Badge>
            ) : null}
          </span>
        }
        data-testid="sync-run-details"
        data-run={id}>
        {run ? (
          <Body run={run} vault={vault} now={now} />
        ) : asked.error ? (
          <InlineError error={asked.error} />
        ) : asked.isPending ? (
          <Loading rows={4} />
        ) : (
          <p className="text-sm text-fg-muted">This run is no longer on record. Runs are kept up to 30 days, and a busy server keeps fewer of those that succeeded.</p>
        )}
      </DialogContent>
    </Dialog>
  )
}
