'use client'

import React from 'react'
import Link from 'next/link'
import { Badge } from '@/components/ui/Badge'
import { InlineError } from '@/components/ui/State'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { formatBytes, formatInt } from '@/lib/format'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import { Notice } from '@/features/recovery/shared'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import { storageTierOptions } from '@/features/vaults/fields'
import { bucketRefusal } from '@/models/bucketRules'
import { bucketState, type Bucket } from '@/models/vaultBuckets'

// Small pieces the bucket screens share.

export const filesText = (files: number, bytes: number) =>
  `${formatInt(files)} ${files === 1 ? 'file' : 'files'} (${formatBytes(bytes)})`

export const tierLabel = (provider: string | undefined, tier: string | null | undefined) =>
  !tier ? 'Provider default' : (storageTierOptions(provider)?.find(t => t.value === tier)?.label ?? tier)

export const BucketStateBadge = ({ bucket }: { bucket: Pick<Bucket, 'state'> }) => {
  const state = bucketState(bucket)
  return (
    <Badge tone={state.tone} dot pulse={state.pulse}>
      {state.label}
    </Badge>
  )
}

// A refusal's code in plain words with what to do about it; anything else as the server said it.
export const BucketRefusal = ({
  error,
  code,
  vaultId,
  onLeave,
}: {
  error?: unknown
  code?: string // known before asking
  vaultId: number
  onLeave?: () => void // a link was followed
}) => {
  const refusal = bucketRefusal(code ?? (isWsError(error) ? error.code : null), vaultId)
  if (!refusal) return <InlineError error={error} />
  return (
    <Notice tone="warn" icon={TriangleExclamationIcon} role="alert" testId="bucket-refusal">
      <p>{refusal.text}</p>
      {refusal.detail && error ?
        <p className="mt-1 text-xs break-words text-fg-subtle">{errorMessage(error)}</p>
      : null}
      {refusal.command ? <CommandCopy command={refusal.command} /> : null}
      {refusal.link ?
        <Link href={refusal.link.href} onClick={onLeave} className="mt-1 inline-block text-accent-text hover:underline">
          {refusal.link.label}
        </Link>
      : null}
    </Notice>
  )
}

// The first few paths a report names, and how many more there are.
export const PathList = ({ paths, more }: { paths: string[]; more: number }) =>
  paths.length ?
    <ul className="mt-1.5 space-y-0.5 font-mono text-xs break-all text-fg-subtle">
      {paths.map(path => (
        <li key={path}>{path}</li>
      ))}
      {more ? <li className="font-sans">and {formatInt(more)} more</li> : null}
    </ul>
  : null
