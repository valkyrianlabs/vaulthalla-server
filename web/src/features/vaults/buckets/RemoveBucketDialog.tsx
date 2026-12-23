'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { formatInt, formatMoney } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { DefinitionList } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'
import type { VaultDetail } from '@/features/vaults/model'
import { refreshBuckets } from '@/features/vaults/buckets/hooks'
import { BucketRefusal, filesText, PathList } from '@/features/vaults/buckets/parts'
import { removalProblems, type BucketRemoval } from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'

// Taking one of several buckets out of a vault: the server's report (vault.remote.remove without `confirm`, no request
// to any bucket), the choices it offers, then the vault's name typed and the keys step-up.
const RemoveBucketDialog = ({ vault, bucket, onClose }: { vault: VaultDetail; bucket: Bucket; onClose: () => void }) => {
  const ids = useId()
  const [fetchFirst, setFetchFirst] = useState(false)
  const [archivedOk, setArchivedOk] = useState(false)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const report = useWs(
    'vault.remote.remove',
    { vault_id: vault.id, remote_id: bucket.id, fetch_first: fetchFirst, archived_ok: archivedOk },
    { staleTime: 0, gcTime: 0, retry: false, placeholderData: previous => previous },
  )
  const data = report.data
  const problems = data && !report.isPlaceholderData ? removalProblems(data, { fetchFirst, archivedOk }, bucket.state === 'paused') : []
  const possible = Boolean(data) && !report.isPlaceholderData && !report.error && !data!.blockers.length

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.send('vault.remote.remove', {
        vault_id: vault.id,
        remote_id: bucket.id,
        fetch_first: fetchFirst,
        archived_ok: archivedOk,
        confirm: typed,
      })
      await refreshBuckets()
      notify.success('Removing the bucket', bucket.bucket)
      onClose()
    } catch (e) {
      setError(e)
      void invalidate('vault.remote.remove', 'vault.remote.list')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={next => (next || busy ? undefined : onClose())}>
      <DialogContent
        size="lg"
        title={`Remove ${bucket.bucket} from ${vault.name}?`}
        description="The vault stops using this bucket and keeps its other ones. The bucket and everything in it stay as they are."
        footer={
          <>
            <Button variant="ghost" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button
              variant="danger-solid"
              loading={busy}
              disabled={!possible || typed !== vault.name}
              onClick={() => void submit()}
              data-testid="bucket-remove-confirm">
              Remove bucket
            </Button>
          </>
        }
        data-testid="bucket-remove-dialog">
        <div className="space-y-4">
          {data ?
            <>
              <Report report={data} />
              {data.plan.only_copy.files ?
                <Choice id={`${ids}-fetch`} checked={fetchFirst} disabled={busy} onChange={setFetchFirst} testId="bucket-remove-fetch">
                  Download the {filesText(data.plan.only_copy.files, data.plan.only_copy.bytes)} only this bucket has to this server first.{' '}
                  <span className="text-fg-subtle">
                    The provider bills that:{' '}
                    {data.plan.fetch_cost && data.plan.currency ?
                      `about ${formatMoney(data.plan.fetch_cost, data.plan.currency)}`
                    : `the cost isn’t known${data.plan.unpriced ? ` (${data.plan.unpriced})` : ''}`}
                    .
                  </span>
                </Choice>
              : null}
              {data.plan.only_archived.files ?
                <Choice id={`${ids}-archived`} checked={archivedOk} disabled={busy} onChange={setArchivedOk} testId="bucket-remove-archived">
                  I accept that {filesText(data.plan.only_archived.files, data.plan.only_archived.bytes)} can only be opened after a restore,
                  which takes hours and is billed.
                </Choice>
              : null}
              {problems.map(problem => (
                <Notice
                  key={`${problem.key}-${problem.title}`}
                  tone="warn"
                  icon={TriangleExclamationIcon}
                  title={problem.title}
                  testId={`bucket-remove-${problem.key}`}>
                  {problem.todo}
                  <PathList paths={problem.paths} more={problem.more} />
                </Notice>
              ))}
              {possible ?
                <>
                  <p className="text-sm text-fg-muted">
                    The provider keeps billing the bucket until you empty it there. Only an empty bucket can be added to the
                    vault again.
                  </p>
                  <Field label={`Type “${vault.name}” to confirm`} htmlFor={`${ids}-typed`}>
                    <Input id={`${ids}-typed`} autoComplete="off" value={typed} onChange={e => setTyped(e.target.value)} />
                  </Field>
                </>
              : null}
            </>
          : report.error ?
            <BucketRefusal error={report.error} vaultId={vault.id} onLeave={onClose} />
          : <div className="space-y-2">
              <Skeleton />
              <Skeleton className="w-2/3" />
            </div>
          }
          {error ? <BucketRefusal error={error} vaultId={vault.id} onLeave={onClose} /> : null}
        </div>
      </DialogContent>
    </Dialog>
  )
}

const Choice = ({
  id,
  checked,
  disabled,
  onChange,
  testId,
  children,
}: {
  id: string
  checked: boolean
  disabled: boolean
  onChange: (checked: boolean) => void
  testId: string
  children: React.ReactNode
}) => (
  <label htmlFor={id} className="flex items-start gap-2.5 text-sm text-fg">
    <Checkbox id={id} className="mt-0.5" checked={checked} disabled={disabled} onCheckedChange={onChange} data-testid={testId} />
    <span>{children}</span>
  </label>
)

const Report = ({ report }: { report: BucketRemoval }) => {
  const p = report.plan
  const items: [React.ReactNode, React.ReactNode][] = [
    ['In this bucket', `${formatInt(p.held)} of the vault’s ${filesText(p.files, p.bytes)}`],
  ]
  if (p.disk_only.files)
    items.push(['Then only on this server', `${filesText(p.disk_only.files, p.disk_only.bytes)}, until the other buckets have them`])
  return <DefinitionList items={items} />
}

export default RemoveBucketDialog
