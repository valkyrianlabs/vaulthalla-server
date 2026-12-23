'use client'

import React, { useId, useState } from 'react'
import { api } from '@/lib/session'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Select } from '@/components/ui/Field'
import { notify } from '@/components/ui/Toast'
import { storageTierHint, storageTierOptions } from '@/features/vaults/fields'
import type { VaultDetail } from '@/features/vaults/model'
import { refreshBuckets } from '@/features/vaults/buckets/hooks'
import { BucketRefusal } from '@/features/vaults/buckets/parts'
import { READ_FIRST, READ_LAST, readOrderLabel } from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'

// One of several buckets: its storage tier for new files, and when files are read from it.
const BucketSettingsDialog = ({
  vault,
  bucket,
  provider,
  onClose,
}: {
  vault: VaultDetail
  bucket: Bucket
  provider: string
  onClose: () => void
}) => {
  const ids = useId()
  const [tier, setTier] = useState(bucket.storage_tier ?? '')
  const [rank, setRank] = useState(bucket.read_rank === null ? '' : String(bucket.read_rank))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const tiers = storageTierOptions(provider)
  const tierChanged = tier !== (bucket.storage_tier ?? '')
  const rankChanged = rank !== (bucket.read_rank === null ? '' : String(bucket.read_rank))
  const ranks = [...new Set([null, READ_FIRST, READ_LAST, bucket.read_rank])]

  const save = async (event: React.FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.send('vault.remote.set', {
        vault_id: vault.id,
        remote_id: bucket.id,
        ...(tierChanged ? { storage_tier: tier || 'default' } : {}),
        ...(rankChanged ? { read_rank: rank === '' ? null : Number(rank) } : {}),
      })
      await refreshBuckets()
      notify.success('Bucket settings saved', bucket.bucket)
      onClose()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={next => (next || busy ? undefined : onClose())}>
      <DialogContent
        title={`Settings of ${bucket.bucket}`}
        footer={
          <>
            <Button variant="ghost" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" form={`${ids}-form`} variant="primary" loading={busy} disabled={!tierChanged && !rankChanged}>
              Save
            </Button>
          </>
        }
        data-testid="bucket-settings-dialog">
        <form id={`${ids}-form`} onSubmit={save} className="space-y-4">
          {tiers ?
            <Field
              label="Storage tier for new files"
              htmlFor={`${ids}-tier`}
              hint={`Files already in the bucket keep theirs. ${storageTierHint(provider, tier) ?? ''}`.trim()}>
              <Select id={`${ids}-tier`} value={tier} onChange={e => setTier(e.target.value)}>
                {tiers.map(t => (
                  <option key={t.value || 'default'} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </Select>
            </Field>
          : null}
          <Field
            label="Read from this bucket"
            htmlFor={`${ids}-rank`}
            hint="For files that aren’t on this server. By price reads where the provider charges least for a download. If one bucket fails, the next is used.">
            <Select id={`${ids}-rank`} value={rank} onChange={e => setRank(e.target.value)}>
              {ranks.map(r => (
                <option key={r ?? 'price'} value={r === null ? '' : String(r)}>
                  {readOrderLabel(r)}
                </option>
              ))}
            </Select>
          </Field>
          {error ? <BucketRefusal error={error} vaultId={vault.id} onLeave={onClose} /> : null}
        </form>
      </DialogContent>
    </Dialog>
  )
}

export default BucketSettingsDialog
