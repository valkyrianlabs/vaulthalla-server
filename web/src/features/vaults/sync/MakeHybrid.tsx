'use client'

import React, { useState } from 'react'
import { useWs, useWsMutation } from '@/lib/query'
import { formatBytes, formatInt, formatMoney } from '@/lib/format'
import { isWsError } from '@/lib/ws/errors'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Select } from '@/components/ui/Field'
import { Panel } from '@/components/ui/Panel'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { CONFLICT_OPTIONS } from '@/features/vaults/syncPolicy'
import { STORE_NAME, type Store } from '@/models/storedWhere'
import type { HybridReview } from '@/models/localSpace'

type Entry = HybridReview['entries'][number]

// On the Sync & cost tab of a vault with another strategy (docs/vaults/s3-r2-vaults.md, "Making An Existing Vault Hybrid").
const MakeHybrid = ({ vault }: { vault: { id: number; name: string } }) => {
  const [open, setOpen] = useState(false)
  return (
    <Panel
      title="Choose what is stored on disk and what in the cloud"
      description="In a hybrid vault you choose it for each file and folder at the top of the vault. The change itself moves nothing."
      actions={<Button onClick={() => setOpen(true)}>Change to hybrid…</Button>}>
      {open ? <Convert vault={vault} onClose={() => setOpen(false)} /> : null}
    </Panel>
  )
}

const Convert = ({ vault, onClose }: { vault: { id: number; name: string }; onClose: () => void }) => {
  const review = useWs('sync.hybrid.review', { vault_id: vault.id }, { retry: false, staleTime: 0, gcTime: 0 })
  const [chosen, setChosen] = useState<Record<string, Store>>({})
  const data = review.data
  const storeOf = (e: Entry) => chosen[e.path] ?? e.store
  const cloud = (data?.entries ?? []).filter(e => storeOf(e) === 'cloud')
  const archives = cloud.some(e => e.archives)
  const convert = useWsMutation('sync.hybrid.convert', {
    toPayload: (plan: string) => ({
      vault_id: vault.id,
      plan,
      entries: (data?.entries ?? []).map(e => ({ path: e.path, store: storeOf(e) })),
      ...(archives ? { archived_ok: true } : {}),
    }),
    invalidates: ['storage.vault.get', 'storage.vault.list', 'fs.local.status', 'stats.vault.sync', 'sync.parity.get'],
    onSuccess: () => {
      notify.success(`“${vault.name}” is a hybrid vault now`)
      onClose()
    },
  })
  const changed = isWsError(convert.error) && convert.error.code === 'hybrid_plan_changed'
  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent
        title={`Change “${vault.name}” to hybrid`}
        footer={
          <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button
              variant="primary"
              loading={convert.isPending}
              disabled={!data || Boolean(data.refused)}
              onClick={async () => {
                try {
                  await convert.mutateAsync(data!.plan)
                } catch {
                  void review.refetch()
                }
              }}>
              Change to hybrid
            </Button>
          </>
        }>
        {review.isPending ? <div className="skeleton h-24" />
        : !data ?
          isWsError(review.error, 'denied') ?
            <p className="text-fg-muted text-sm">It takes the right to change this vault and its sync settings.</p>
          : <InlineError error={review.error} />
        : data.refused ? <InlineError error={new Error(sentence(data.refused.text))} />
        : <div className="space-y-4" data-testid="hybrid-review">
            <What review={data} />
            {data.entries.some(e => e.on_disk.files < e.files.files) ?
              <Choices entries={data.entries} storeOf={storeOf} choose={(path, store) => setChosen(now => ({ ...now, [path]: store }))} currency={data.currency} />
            : null}
            {archives ?
              <div className="rounded-card border-warn/40 bg-warn-soft space-y-1.5 border p-3.5" data-testid="archived">
                <p className="text-fg text-sm font-medium">Some of these files are archived in the bucket</p>
                <p className="text-fg-muted text-sm">Opening one takes a restore first, which lasts hours and is billed.</p>
                {data.archived_conditions.map(c => <p key={c} className="text-fg-subtle text-xs">{c}</p>)}
              </div>
            : null}
            <Ends review={data} />
            {changed ? <p className="text-warn text-sm">The vault has changed meanwhile. Look at it again.</p> : <InlineError error={convert.error} />}
          </div>}
      </DialogContent>
    </Dialog>
  )
}

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

const What = ({ review }: { review: HybridReview }) => (
  <p className="text-fg-muted text-sm">
    {review.entries.some(e => e.on_disk.files < e.files.files) ?
      'Choose where each file and folder at the top of the vault is stored. Nothing is moved now. What is stored in the cloud leaves this server by itself afterwards.'
    : 'Every file is on this server and stays there: all of it is stored on disk. Nothing is moved. In the file browser you can then store files and folders at the top of the vault in the cloud only.'}
  </p>
)

const Choices = ({ entries, storeOf, choose, currency }: { entries: Entry[]; storeOf: (e: Entry) => Store; choose: (path: string, store: Store) => void; currency: string | null }) => (
  <ul className="divide-line/60 rounded-control border-line max-h-80 divide-y overflow-y-auto border">
    {entries.map(e => {
      const name = e.path.slice(1)
      const away = e.files.bytes - e.on_disk.bytes
      const store = storeOf(e)
      return (
        <li key={e.path} className="flex items-center justify-between gap-4 px-3 py-2">
          <div className="min-w-0">
            <p className="text-fg truncate text-sm" title={name}>{name}</p>
            <p className="text-fg-subtle tabular text-xs">
              {!e.files.files ? 'Empty'
              : e.on_disk.files === e.files.files ? `${formatBytes(e.files.bytes)}, all on this server`
              : !e.on_disk.files ? `${formatBytes(e.files.bytes)}, none on this server`
              : `${formatBytes(e.on_disk.bytes)} of ${formatBytes(e.files.bytes)} on this server`}
            </p>
            {store === 'disk' && away > 0 ?
              <p className="text-fg-subtle tabular text-xs">
                {formatBytes(away)} {e.fetch_cost === null ? 'stay in the cloud until somebody opens them' : `stay in the cloud until somebody opens them (about ${formatMoney(Number(e.fetch_cost), currency ?? 'USD')} to download)`}
              </p>
            : null}
          </div>
          <div className="w-40 shrink-0">
            <Select aria-label={`Where ${name} is stored`} value={store} onChange={event => choose(e.path, event.target.value as Store)}>
              {(['disk', 'cloud'] as const).map(s => <option key={s} value={s}>{STORE_NAME[s]}</option>)}
            </Select>
          </div>
        </li>
      )
    })}
  </ul>
)

const Ends = ({ review }: { review: HybridReview }) => {
  const policy = CONFLICT_OPTIONS.find(o => o.value === review.conflict_policy)?.label ?? review.conflict_policy
  const lines = [
    policy ? `The conflict policy “${policy}”. This server alone decides what is in the bucket from then on.` : null,
    review.limit_bytes ? `The limit of ${formatBytes(review.limit_bytes)} for this server’s disk.` : null,
    review.settings.length ? `The settings below the top of the vault: ${review.settings.slice(0, 5).map(s => s.path).join(', ')}${review.settings.length > 5 ? ` and ${formatInt(review.settings.length - 5)} more` : ''}.` : null,
  ].filter(Boolean)
  if (!lines.length && !review.hidden) return null
  return (
    <div className="space-y-1.5 text-sm">
      {lines.length ?
        <>
          <p className="text-fg font-medium">This ends</p>
          <ul className="text-fg-muted list-disc space-y-1 pl-5">{lines.map(line => <li key={line}>{line}</li>)}</ul>
        </>
      : null}
      {review.hidden ? <p className="text-fg-subtle text-xs">{formatInt(review.hidden)} more that your role doesn’t show you {review.hidden === 1 ? 'is' : 'are'} stored as the server proposes.</p> : null}
    </div>
  )
}

export default MakeHybrid
