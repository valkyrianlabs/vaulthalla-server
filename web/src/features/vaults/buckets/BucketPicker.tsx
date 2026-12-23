'use client'

import React, { useId, useState } from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { Field, Input, Select } from '@/components/ui/Field'
import { Button } from '@/components/ui/Button'
import { isBound, useUpstreamPerms } from '@/features/credentials/upstream/hooks'
import { useCredentialPerms } from '@/features/credentials/useCredentials'
import { useCredentials } from '@/features/vaults/hooks'
import { storageTierHint, storageTierOptions } from '@/features/vaults/fields'

// Choosing a provider credential, one of its buckets and a storage tier: for a vault's first bucket (attach) and for a
// further one (add). A credential with provider administration lists its account's buckets; any other takes a name.

export interface BucketChoice {
  apiKeyId: string
  bucket: string
  tier: string
}

export const EMPTY_CHOICE: BucketChoice = { apiKeyId: '', bucket: '', tier: '' }

export const BucketPicker = ({
  vaultId,
  value,
  onChange,
  children,
}: {
  vaultId: number
  value: BucketChoice
  onChange: (value: BucketChoice) => void
  children?: React.ReactNode // more fields of the same grid
}) => {
  const ids = useId()
  const credentials = useCredentials()
  const upstream = useUpstreamPerms()
  const canCreateCredential = useCredentialPerms().create
  const [typing, setTyping] = useState(Boolean(value.bucket))
  const credential = credentials.data?.find(c => String(c.api_key_id) === value.apiKeyId)
  const tiers = storageTierOptions(credential?.provider)
  const canList = Boolean(credential?.admin_enabled) && upstream.view
  const inventory = useWs(
    'upstream.bucket.list',
    { api_key_id: credential?.api_key_id ?? 0, max: 1000 },
    {
      enabled: canList && !typing,
      retry: false,
      select: d => d.inventory.buckets.filter(b => !b.is_protected && !isBound(b.vault_id)),
    },
  )
  const listed = canList && !typing && !inventory.isError
  const setup = `/credentials/new?vault=${vaultId}`

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Provider credential" htmlFor={`${ids}-key`} required>
          <Select
            id={`${ids}-key`}
            value={value.apiKeyId}
            // A tier and a listed bucket belong to the credential; a typed name may be there on purpose.
            onChange={e => onChange({ apiKeyId: e.target.value, bucket: listed ? '' : value.bucket, tier: '' })}>
            <option value="">Choose a credential</option>
            {(credentials.data ?? []).map(c => (
              <option key={c.api_key_id} value={c.api_key_id}>
                {c.name}
                {c.provider ? ` · ${c.provider}` : ''}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          label="Bucket"
          htmlFor={`${ids}-bucket`}
          required
          hint={
            listed && inventory.data && !inventory.data.length ? 'This account has no bucket that is free to use.'
            : inventory.isError && !typing ? 'The account’s buckets can’t be listed. Type the name.'
            : 'It must be empty, and no other vault may use it.'
          }>
          {listed ?
            <Select id={`${ids}-bucket`} className="font-mono" value={value.bucket} onChange={e => onChange({ ...value, bucket: e.target.value })}>
              <option value="">{inventory.isPending ? 'Loading…' : 'Choose a bucket'}</option>
              {(inventory.data ?? []).map(b => (
                <option key={b.name} value={b.name}>
                  {b.name}
                  {b.region ? ` · ${b.region}` : ''}
                </option>
              ))}
            </Select>
          : <Input
              id={`${ids}-bucket`}
              className="font-mono"
              autoComplete="off"
              spellCheck={false}
              value={value.bucket}
              onChange={e => onChange({ ...value, bucket: e.target.value })}
            />
          }
        </Field>
        {/* One default tier: nothing to choose. */}
        {credential && !tiers ? null : (
          <Field label="Storage tier" htmlFor={`${ids}-tier`} hint={storageTierHint(credential?.provider, value.tier)}>
            <Select id={`${ids}-tier`} disabled={!tiers} value={value.tier} onChange={e => onChange({ ...value, tier: e.target.value })}>
              {(tiers ?? [{ value: '', label: 'Provider default' }]).map(t => (
                <option key={t.value || 'default'} value={t.value}>
                  {t.label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        {children}
      </div>
      <p className="text-xs text-fg-subtle">
        {canList && !inventory.isError ?
          <>
            <Button variant="link" className="h-auto p-0 text-xs" onClick={() => setTyping(v => !v)}>
              {typing ? 'Choose from a list' : 'Type a bucket name'}
            </Button>
            {' · '}
          </>
        : null}
        No empty bucket yet? Create one at your provider
        {canCreateCredential ?
          <>
            , or{' '}
            <Link href={setup} className="text-accent-text hover:underline">
              add a credential
            </Link>
            : for AWS that can create the bucket too.
          </>
        : '.'}
      </p>
    </div>
  )
}
