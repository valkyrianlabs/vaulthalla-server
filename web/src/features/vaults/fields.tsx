'use client'

import React from 'react'
import { useController } from 'react-hook-form'
import { SizeInput } from '@/components/ui/SizeInput'
import { formatBytes } from '@/lib/format'

// Form pieces shared by "New vault" and vault settings.

// Bytes; null, as the daemon's 0, is "no quota".
export const QuotaInput = ({ id }: { id: string }) => {
  const { field } = useController<{ quota: number | null }, 'quota'>({ name: 'quota' })
  return <SizeInput id={id} value={field.value} onChange={field.onChange} unitLabel="Quota unit" placeholder="Unlimited" />
}

// FUSE directory names are one path component (the daemon refuses separators and dot names).
export const validateFuseName = (value: string | null | undefined) => {
  const clean = (value ?? '').trim()
  if (!clean) return true
  if (clean === '.' || clean === '..' || /[/\\\0]/.test(clean)) return 'Use a single folder name: no slashes, not . or ..'
  return true
}

// S3-safe slug: what the gateway and FUSE derive names from.
export const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/

type StorageTierOption = { value: string; label: string; hint?: string }

const RETRIEVAL_FEE = 'Reads are immediate, with a retrieval fee for every GB.'
const archiveHint = (wait: string, days: number) =>
  `Files stored only in the bucket can’t be read until you request a restore (vh fs restore), which takes ${wait} and is billed by AWS. Minimum storage duration ${days} days. For large files you rarely read.`

// The tiers a vault on this provider can choose, with what choosing one means. Kept in step with the server's own list
// (core/src/storage/s3/provider/Aws.cpp, CloudflareR2.cpp), which has the last word.
export const storageTierOptions = (provider?: string): StorageTierOption[] | null => {
  if (provider === 'AWS')
    return [
      { value: '', label: 'Provider default' },
      { value: 'standard', label: 'Standard' },
      { value: 'standard_ia', label: 'Standard-IA', hint: `${RETRIEVAL_FEE} Minimum storage duration 30 days.` },
      {
        value: 'onezone_ia',
        label: 'One Zone-IA',
        hint: `${RETRIEVAL_FEE} Minimum storage duration 30 days. Kept in one Availability Zone: not for the only copy of a file.`,
      },
      {
        value: 'intelligent_tiering',
        label: 'Intelligent-Tiering',
        hint: `AWS bills a monthly monitoring fee for every file of ${formatBytes(128 * 1024)} or more.`,
      },
      {
        value: 'glacier_ir',
        label: 'Glacier Instant Retrieval',
        hint: `${RETRIEVAL_FEE} Minimum storage duration 90 days.`,
      },
      { value: 'glacier', label: 'Glacier Flexible Retrieval', hint: archiveHint('3 to 12 hours', 90) },
      { value: 'deep_archive', label: 'Glacier Deep Archive', hint: archiveHint('12 to 48 hours', 180) },
    ]
  if (provider === 'Cloudflare R2')
    return [
      { value: '', label: 'Provider default' },
      { value: 'standard', label: 'Standard' },
      { value: 'infrequent_access', label: 'Infrequent Access' },
    ]
  return null
}

export const storageTierHint = (provider: string | undefined, tier: string | undefined) =>
  storageTierOptions(provider)?.find(t => t.value === (tier ?? ''))?.hint
