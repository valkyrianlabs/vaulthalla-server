'use client'

import React, { useState } from 'react'
import { useWs, useWsMutation } from '@/lib/query'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { formatBytes, formatDateTime, formatInt } from '@/lib/format'
import { isWsError } from '@/lib/ws/errors'
import { files } from '@/features/vaults/progress/model'
import type { WsModels } from '@/util/generated/wsContract'

type Review = WsModels['SyncMirrorReview']
type Group = Review['deletes']

const objects = (n: number) => `${formatInt(n)} ${n === 1 ? 'object' : 'objects'}`

// A mirror goes one way, from the server to the bucket. One that wasn't always so, or whose bucket holds something else, waits
// here until somebody has seen what that does to the bucket (docs/vaults/sync.md, "A mirror that waits for you").
const MirrorWaiting = ({ vaultId, hold }: { vaultId: number; hold: 'bucket' | 'both' }) => {
  const [open, setOpen] = useState(false)
  return (
    <Panel title="This mirror waits for you">
      <p className="text-sm text-fg-muted">
        {hold === 'both' ?
          'The bucket was in charge of this vault, and a mirror goes the other way: from this server to the bucket. Until you confirm that, nothing is uploaded, and nothing is replaced or deleted on either side. To keep taking changes from the bucket, choose the strategy Sync below.'
        : 'New and changed files are uploaded. Whatever else is in the bucket stays as it is until you have seen what a mirror does to it.'}
      </p>
      {open ?
        <Look vaultId={vaultId} />
      : <Button className="mt-3" onClick={() => setOpen(true)}>
          Show what would happen
        </Button>}
    </Panel>
  )
}

const Look = ({ vaultId }: { vaultId: number }) => {
  const review = useWs('sync.mirror.review', { vault_id: vaultId }, { retry: false })
  const confirm = useWsMutation('sync.mirror.confirm', {
    toPayload: (plan: string) => ({ vault_id: vaultId, plan }),
    invalidates: ['storage.vault.get', 'sync.parity.get', 'sync.mirror.review'],
    onSuccess: () => {
      notify.success('The bucket follows the vault from the next sync on')
    },
  })
  if (review.isPending) return <div className="skeleton mt-3 h-24" />
  if (review.error || !review.data)
    return isWsError(review.error, 'denied') ?
        <p className="mt-3 text-sm text-fg-subtle">Somebody who may change this vault and its sync settings has to confirm it.</p>
      : <InlineError className="mt-3" error={review.error} />

  const { deletes, replaces, sends, plan, listed_at: listedAt } = review.data
  const changed = isWsError(confirm.error) && confirm.error.code === 'mirror_plan_changed'
  const nothing = !deletes.files && !replaces.files && !sends.files
  const does = [
    deletes.files ? `delete ${objects(deletes.files)}` : null,
    replaces.files ? `replace ${objects(replaces.files)}` : null,
    sends.files ? `upload ${files(sends.files)}` : null,
  ].filter(Boolean)
  const label = nothing ? 'Mirror to the bucket' : does.join(', ')
  return (
    <div className="mt-4 space-y-4" data-testid="mirror-review">
      <List title="Deleted from the bucket" hint="No file of this vault has them." group={deletes} />
      <List title="Replaced in the bucket" hint="Something else changed them, or this server can’t tell that it put them there." group={replaces} />
      <List title="Uploaded" hint="Files the bucket lacks." group={sends} />
      {nothing ? <p className="text-sm text-fg">Nothing in the bucket would change now.</p> : null}
      <p className="text-xs text-fg-subtle">
        {listedAt ? `As the provider listed the bucket on ${formatDateTime(listedAt)}.` : 'From this server’s records. The provider hasn’t listed the bucket yet.'}
      </p>
      {changed ? <p className="text-sm text-warn">The list has changed. Look at it again.</p> : <InlineError error={confirm.error} />}
      <Button
        variant={deletes.files || replaces.files ? 'danger' : 'primary'}
        loading={confirm.isPending}
        onClick={async () => {
          try {
            await confirm.mutateAsync(plan)
          } catch {
            void review.refetch()
          }
        }}>
        {label.charAt(0).toUpperCase() + label.slice(1)}
      </Button>
    </div>
  )
}

const List = ({ title, hint, group }: { title: string; hint: string; group: Group }) =>
  group.files ?
    <section>
      <h3 className="text-sm font-medium text-fg">
        {title}: {formatInt(group.files)} <span className="font-normal text-fg-subtle">({formatBytes(group.bytes)})</span>
      </h3>
      <p className="text-xs text-fg-subtle">{hint}</p>
      <ul className="mt-1.5 max-h-60 divide-y divide-line/60 overflow-y-auto rounded-control border border-line">
        {group.first.map(item => (
          <li key={item.path} className="flex items-baseline justify-between gap-4 px-3 py-1.5 text-sm">
            <span className="min-w-0 truncate" title={item.path}>
              {item.path}
            </span>
            <span className="shrink-0 text-xs text-fg-subtle tabular">{formatBytes(item.bytes)}</span>
          </li>
        ))}
        {group.first.length < group.files ?
          <li className="px-3 py-1.5 text-xs text-fg-subtle">and {formatInt(group.files - group.first.length)} more</li>
        : null}
      </ul>
    </section>
  : null

export default MirrorWaiting
