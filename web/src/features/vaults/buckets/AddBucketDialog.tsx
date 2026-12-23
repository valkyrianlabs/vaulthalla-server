'use client'

import React, { useId, useState } from 'react'
import Link from 'next/link'
import { api } from '@/lib/session'
import { formatMoney } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { DefinitionList } from '@/components/ui/Panel'
import { notify } from '@/components/ui/Toast'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { Notice } from '@/features/recovery/shared'
import { storageTierHint } from '@/features/vaults/fields'
import { useCredentials } from '@/features/vaults/hooks'
import type { VaultDetail } from '@/features/vaults/model'
import { BucketPicker, EMPTY_CHOICE, type BucketChoice } from '@/features/vaults/buckets/BucketPicker'
import { refreshBuckets } from '@/features/vaults/buckets/hooks'
import { BucketRefusal, filesText, tierLabel } from '@/features/vaults/buckets/parts'
import {
  estimateTotal,
  isArchiveTier,
  knownAddRefusal,
  needsLifecycleRule,
  validateShortName,
  type BucketEstimate,
} from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'

// Giving a vault another bucket, in two steps: choose it, then see what filling it sends and costs (vault.remote.add
// without `start`: the bucket is listed, nothing is written) before anything is added. Starting asks the keys step-up.
const AddBucketDialog = ({
  vault,
  buckets,
  initial,
  onClose,
}: {
  vault: VaultDetail
  buckets: Bucket[]
  initial?: Partial<BucketChoice>
  onClose: () => void
}) => {
  const ids = useId()
  const credentials = useCredentials()
  const [choice, setChoice] = useState<BucketChoice>({ ...EMPTY_CHOICE, ...initial })
  const [name, setName] = useState('')
  const [report, setReport] = useState<BucketEstimate | null>(null)
  const [busy, setBusy] = useState<null | 'check' | 'add'>(null)
  const [error, setError] = useState<unknown>(null)
  const refused = knownAddRefusal({ ...vault, remotes: buckets })
  const provider = credentials.data?.find(c => String(c.api_key_id) === choice.apiKeyId)?.provider
  const nameError = validateShortName(name, buckets.map(b => b.name))
  const ready = Boolean(choice.apiKeyId && choice.bucket.trim()) && !nameError

  const send = async (start: boolean) => {
    setBusy(start ? 'add' : 'check')
    setError(null)
    try {
      const answer = await api.send('vault.remote.add', {
        vault_id: vault.id,
        api_key_id: Number(choice.apiKeyId),
        bucket: choice.bucket.trim(),
        name: name.trim() || null,
        storage_tier: choice.tier || null,
        start,
      })
      if (!start) return setReport(answer)
      await refreshBuckets()
      notify.success('Bucket added', answer.sync_enabled ? 'The vault’s sync is filling it now.' : undefined)
      onClose()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(null)
    }
  }

  const footer =
    refused ? <Button onClick={onClose}>Close</Button>
    : report ?
      <>
        <Button variant="ghost" disabled={busy !== null} onClick={() => (setReport(null), setError(null))}>
          Back
        </Button>
        <Button variant="primary" loading={busy === 'add'} onClick={() => void send(true)} data-testid="bucket-add-start">
          Add bucket
        </Button>
      </>
    : <>
        <Button variant="ghost" disabled={busy !== null} onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" form={`${ids}-form`} variant="primary" loading={busy === 'check'} disabled={!ready}>
          {busy === 'check' ? 'Checking the bucket…' : 'Check and estimate'}
        </Button>
      </>

  return (
    <Dialog open onOpenChange={next => (next || busy ? undefined : onClose())}>
      <DialogContent
        size="lg"
        title={report ? 'What adding this bucket does' : 'Add a bucket'}
        description={
          report || refused ? undefined : (
            `It gets a full copy of “${vault.name}”, encrypted, and stays up to date with the vault. You see what it costs before anything is sent.`
          )
        }
        footer={footer}
        data-testid="bucket-add-dialog">
        <div className="space-y-4">
          {refused ?
            <BucketRefusal code={refused} vaultId={vault.id} onLeave={onClose} />
          : report ?
            <Estimate vault={vault} report={report} provider={provider} onLeave={onClose} />
          : <form
              id={`${ids}-form`}
              noValidate
              onSubmit={event => {
                event.preventDefault()
                if (ready) void send(false)
              }}>
              <fieldset disabled={busy !== null}>
                <BucketPicker vaultId={vault.id} value={choice} onChange={setChoice}>
                  <Field
                    label="Short name"
                    htmlFor={`${ids}-name`}
                    error={nameError ?? undefined}
                    hint="What to call it here and in commands. Empty uses the provider’s, such as b2. It can’t be changed later.">
                    <Input
                      id={`${ids}-name`}
                      className="font-mono"
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={Boolean(nameError)}
                      value={name}
                      onChange={e => setName(e.target.value)}
                    />
                  </Field>
                </BucketPicker>
              </fieldset>
            </form>
          }
          {error ? <BucketRefusal error={error} vaultId={vault.id} onLeave={onClose} /> : null}
        </div>
      </DialogContent>
    </Dialog>
  )
}

const Estimate = ({
  vault,
  report,
  provider,
  onLeave,
}: {
  vault: VaultDetail
  report: BucketEstimate
  provider: string | undefined
  onLeave: () => void
}) => {
  const e = report.estimate
  const total = estimateTotal(e)
  const cost = (amount: string | null) => (amount === null || !e.currency ? 'cost unknown' : `about ${formatMoney(amount, e.currency)}`)
  const items: [React.ReactNode, React.ReactNode][] = [
    [
      'New bucket',
      <span key="b">
        {provider ?? report.provider} <span className="font-mono text-xs">{report.bucket}</span>
      </span>,
    ],
    ['Storage tier', tierLabel(provider, report.storage_tier)],
    ['Uploads', `${filesText(e.upload.files, e.upload.bytes)}, ${cost(e.upload.estimated_cost)}`],
    ...e.fetched.map((part): [React.ReactNode, React.ReactNode] => [
      'Downloads first',
      <span key={part.remote_id}>
        {filesText(part.files, part.bytes)} from <span className="font-mono text-xs">{part.bucket}</span>, {cost(part.estimated_cost)}
      </span>,
    ]),
    ...(e.check_files ? [['Read back to check', `Up to ${filesText(e.check_files, e.check_bytes)}`] as [React.ReactNode, React.ReactNode]] : []),
  ]
  return (
    <div className="space-y-4" data-testid="bucket-estimate">
      <div className="rounded-card border border-line bg-surface-1 px-4 py-3">
        <p className="text-xs text-fg-subtle">Once, at list prices</p>
        <p className="mt-0.5 text-lg font-semibold tabular text-fg" data-testid="bucket-estimate-total">
          {total === null || !e.currency ? 'Cost unknown' : `About ${formatMoney(total, e.currency)}`}
        </p>
        <p className="mt-0.5 text-xs text-fg-subtle">
          {e.unpriced ? `${e.unpriced}. ` : ''}
          Keeping the files there is billed every month on top, and isn’t in this figure.
        </p>
      </div>
      <DefinitionList items={items} />
      {e.fetched.length ?
        <Notice tone="warn" icon={TriangleExclamationIcon}>
          Some files aren’t on this server any more. They are downloaded from a bucket the vault already has, which its
          provider bills.
        </Notice>
      : null}
      {e.waiting_for_restore ?
        <Notice tone="warn" icon={TriangleExclamationIcon}>
          {filesText(e.waiting_for_restore, e.waiting_bytes)} can’t be copied yet, because {e.waiting_for_restore === 1 ? 'it is' : 'they are'}{' '}
          archived. Restore them on the server with <code className="font-mono text-xs">vh fs restore</code>. The bucket keeps filling until
          then.
        </Notice>
      : null}
      {e.source_unavailable ?
        <Notice tone="warn" icon={TriangleExclamationIcon}>
          {e.source_unavailable === 1 ? '1 file can’t' : `${e.source_unavailable} files can’t`} be read from the vault’s other bucket right now.
          They are copied once that works again.
        </Notice>
      : null}
      {e.missing ?
        <Notice tone="danger" icon={TriangleExclamationIcon}>
          {e.missing === 1 ? '1 file is' : `${e.missing} files are`} neither on this server nor in a bucket, so there is nothing to copy.
        </Notice>
      : null}
      {isArchiveTier(report.storage_tier) ?
        <Notice tone="warn" icon={TriangleExclamationIcon} title="This tier is an archive">
          {storageTierHint(provider, report.storage_tier ?? '')}
        </Notice>
      : null}
      {needsLifecycleRule(provider) ?
        <Notice tone="warn" icon={TriangleExclamationIcon} title="Set one rule at Backblaze" testId="bucket-b2-lifecycle">
          Backblaze only hides deleted files and keeps billing them. In the Backblaze console, open the bucket’s lifecycle
          settings and add a rule: prefix <code className="font-mono text-xs">o/</code>, delete 1 day after hiding. Never use a rule for the
          whole bucket or for <code className="font-mono text-xs">.vaulthalla/</code>.
        </Notice>
      : null}
      {report.sync_enabled ? null : (
        <Notice tone="warn" icon={TriangleExclamationIcon}>
          This vault’s sync is off. Nothing is sent to the bucket until you{' '}
          <Link href={`/vaults/${vault.id}/sync`} onClick={onLeave} className="text-accent-text hover:underline">
            turn it on
          </Link>
          .
        </Notice>
      )}
      <p className="text-sm text-fg-subtle">Nothing was sent yet. The vault stays in use while the bucket is filled.</p>
    </div>
  )
}

export default AddBucketDialog
