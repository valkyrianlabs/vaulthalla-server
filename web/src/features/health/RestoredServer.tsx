'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, queryClient, useWs, wsKey } from '@/lib/query'
import type { Response } from '@/lib/ws/client'
import { formatBytes, formatDateTime, formatInt } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { InlineError, QueryState } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'

type Report = Response<'vault.remote.catch_up_all'>
type VaultAhead = Report['vaults'][number]

const right = { className: 'text-right', headerClassName: 'text-right' }
const filesText = (n: number) => `${formatInt(n)} ${n === 1 ? 'file' : 'files'}`
const sum = (v: VaultAhead, of: (plan: NonNullable<VaultAhead['buckets'][number]['plan']>) => number) =>
  v.buckets.reduce((n, b) => n + (b.plan ? of(b.plan) : 0), 0)
const figure = (v: VaultAhead, of: Parameters<typeof sum>[1]) =>
  v.buckets.some(b => b.plan) ? <span className="tabular">{formatInt(sum(v, of))}</span> : <span className="text-fg-faint">—</span>

const columns: Column<VaultAhead>[] = [
  {
    key: 'name',
    header: 'Vault',
    cell: v => (
      <div>
        <span className="font-medium text-fg">{v.vault_name}</span>
        <p className="hidden text-xs text-fg-subtle sm:block">Bucket last written {formatDateTime(v.buckets[0]?.published_at, 'at an unknown time')}</p>
      </div>
    ),
  },
  { key: 'new', header: 'Come in', cell: v => figure(v, p => p.files_new), ...right },
  { key: 'changed', header: 'Newer there', cell: v => figure(v, p => p.files_changed), hideBelow: 'sm', ...right },
  { key: 'gone', header: 'To the trash', cell: v => figure(v, p => p.files_deleted), ...right },
  { key: 'both', header: 'Changed on both', cell: v => figure(v, p => p.conflicts), hideBelow: 'md', ...right },
]

// Health → Storage, only while a bucket waits for this answer: the server's database is older than its buckets, and it can't
// prove by itself that no second server is running. One question for the whole server.
export default function RestoredServer() {
  const id = useId()
  const query = useWs('vault.remote.catch_up_all', {}, { retry: false, staleTime: 30_000, refetchOnWindowFocus: false })
  // The statement that was ticked. Another server that shows up changes the question, and the old tick doesn't answer it.
  const [ticked, setTicked] = useState<'only' | 'off' | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  // `second`: this page showed that another server was running. Without that, one that shows up now has to stop the answer.
  const start = async (second: boolean) => {
    setBusy(true)
    setError(null)
    try {
      const answer = await api.send('vault.remote.catch_up_all', { confirm: true, other_server_off: second })
      const started = answer.vaults.filter(v => v.started).length
      queryClient.setQueryData(wsKey('vault.remote.catch_up_all', {}), { ...answer, vaults: answer.vaults.filter(v => !v.started) })
      notify.success(`${formatInt(started)} ${started === 1 ? 'vault takes' : 'vaults take'} in the newer files now`)
      await invalidate('stats.dashboard.overview')
    } catch (e) {
      setError(e)
      void query.refetch()
    } finally {
      setBusy(false)
    }
  }

  return (
    <QueryState query={query}>
      {report => {
        const blockers = report.vaults.flatMap(v => v.buckets.flatMap(b => b.blockers.map(x => ({ ...x, vault: v.vault_name }))))
        const second = report.second_server
        const statement = second ? 'off' : 'only'
        const others = blockers.filter(b => b.code !== 'bucket_still_changing')
        const possible = report.vaults.some(v => v.buckets.every(b => b.blockers.every(x => x.code === 'bucket_still_changing')))
        const bytes = report.vaults.reduce((n, v) => n + sum(v, p => p.bytes_new), 0)
        const gone = report.vaults.reduce((n, v) => n + sum(v, p => p.files_deleted), 0)
        return (
          <div className="space-y-4" data-testid="restored-server">
            {second ? (
              <Notice tone="danger" icon={TriangleExclamationIcon} title="Another server is running with a copy of this server’s database" testId="restored-server-second">
                A bucket changed while this server only watched. Switch one of the two servers off before you go on.
              </Notice>
            ) : null}
            {report.vaults.length ? (
              <DataTable rows={report.vaults} columns={columns} rowKey={v => String(v.vault_id)} empty="" />
            ) : (
              <p className="text-sm text-fg-muted">Nothing waits for an answer any more.</p>
            )}
            {others.map(b => (
              <Notice key={`${b.vault}-${b.code}`} tone="warn" icon={TriangleExclamationIcon} title={`${b.vault} is left out`}>
                {b.message}.
              </Notice>
            ))}
            {report.unasked.map(u => (
              <Notice key={u.vault_id} tone="warn" icon={TriangleExclamationIcon} title={`${u.vault_name} could not be asked`}>
                {u.message}.
              </Notice>
            ))}
            {possible ? (
              <>
                <p className="text-sm text-fg-muted">
                  The newer files come in{bytes ? ` (${formatBytes(bytes)})` : ''}
                  {gone ? `, and ${filesText(gone)} deleted since the backup ${gone === 1 ? 'goes' : 'go'} to the trash here` : ''}. What you
                  changed on this server since the restore is kept and uploaded. A file changed on both sides waits for you as a conflict.
                </p>
                <label htmlFor={`${id}-off`} className="flex items-start gap-2.5 text-sm text-fg">
                  <Checkbox id={`${id}-off`} className="mt-0.5" checked={ticked === statement} disabled={busy} onCheckedChange={next => setTicked(next === true ? statement : null)} />
                  <span>
                    {second ?
                      'The other server is switched off.'
                    : 'This is the only server running with this database. There is no old machine or copy that is still on.'}
                  </span>
                </label>
                <Button variant="primary" loading={busy} disabled={ticked !== statement} onClick={() => void start(second)} data-testid="restored-server-start">
                  Take the newer files in
                </Button>
              </>
            ) : null}
            <InlineError error={error} />
          </div>
        )
      }}
    </QueryState>
  )
}
