// Which buckets a vault has (design/storage/several-buckets.md). The contract says "remote"; the person reads "bucket".
// Every vault and credential page loads this file: what only the bucket screens need is in bucketRules.ts.

import type { WsModels } from '../util/generated/wsContract.ts'
import type { Tone } from '../lib/tone.ts'

export type Bucket = WsModels['VaultRemoteInfo']

// ---- which buckets a vault has -----------------------------------------------------------------------------------------

interface VaultBuckets {
  type?: string
  api_key_id?: number
  bucket?: string
  remotes?: Bucket[]
}

export interface BucketRef {
  name: string // "aws", "b2"; empty when the server names none
  bucket: string
  api_key_id: number
  state: Bucket['state']
  provider?: string
}

// Every bucket of a vault row or detail, in the order they were added; none for a local vault.
export const vaultBuckets = (vault: VaultBuckets): BucketRef[] => {
  if (vault.type === 'local') return []
  if (vault.remotes?.length) return vault.remotes
  if (!vault.bucket && !vault.api_key_id) return []
  return [{ name: '', bucket: vault.bucket ?? '', api_key_id: vault.api_key_id ?? 0, state: 'active' }]
}

export const hasSeveralBuckets = (vault: VaultBuckets): boolean => vaultBuckets(vault).length > 1

// "a, b": how the daemon names several buckets in one text field. A bucket's name never holds a comma.
export const splitBucketNames = (joined: string | null | undefined): string[] =>
  (joined ?? '')
    .split(',')
    .map(name => name.trim())
    .filter(Boolean)

// ---- state -------------------------------------------------------------------------------------------------------------

export const bucketState = (bucket: Pick<Bucket, 'state'>): { label: string; tone: Tone; pulse: boolean } => {
  switch (bucket.state) {
    case 'filling':
      return { label: 'Filling', tone: 'info', pulse: true }
    case 'paused':
      return { label: 'Paused', tone: 'warn', pulse: false }
    case 'removing':
      return { label: 'Being removed', tone: 'info', pulse: true }
    case 'active':
      return { label: 'Active', tone: 'ok', pulse: false }
    default:
      return { label: String(bucket.state), tone: 'unknown', pulse: false }
  }
}

// A mirror that lets a bucket win deletes what that bucket lacks: the server refuses it with several buckets.
export const MIRROR_NEEDS_LOCAL =
  'A vault that mirrors to several buckets must keep the local copy when a file conflicts. Set “On conflict” to “Keep local”.'
