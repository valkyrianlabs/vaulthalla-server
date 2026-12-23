// The buckets of one vault (design/storage/several-buckets.md): what vault.remote.list, .add and .remove answer, in the
// console's words. Pure: numbers and decisions are the daemon's, and an unknown value stays unknown. Core:
// ops/VaultRemote.hpp, vault/Remotes.hpp, vault/RemoteRemoval.hpp. Loaded with the bucket screens only.

import type { WsModels } from '../util/generated/wsContract.ts'
import { MIRROR_NEEDS_LOCAL, type Bucket } from './vaultBuckets.ts'

export type BucketEstimate = WsModels['VaultRemoteAdd']
export type BucketRemoval = WsModels['VaultRemoteRemoval']
type Fill = NonNullable<Bucket['fill']>

export const MAX_BUCKETS = 4

// ---- what it holds -----------------------------------------------------------------------------------------------------

export const lackingFiles = (fill: Fill): number =>
  fill.pending_files + fill.waiting_for_restore + fill.source_unavailable + fill.missing

export const heldFiles = (fill: Fill): number => Math.max(0, fill.files - lackingFiles(fill))

// The share of the vault the bucket holds: by bytes where every missing file has a known size, else by files. Null while
// it is unknown, and never 1 while a file is missing.
export const fillRatio = (fill: Fill | null | undefined): number | null => {
  if (!fill) return null
  if (fill.files <= 0) return 1
  const byFiles = heldFiles(fill) / fill.files
  if (fill.bytes <= 0 || fill.source_unavailable + fill.missing > 0) return byFiles
  const byBytes = Math.min(1, Math.max(0, (fill.bytes - fill.pending_bytes - fill.waiting_bytes) / fill.bytes))
  return byBytes >= 1 && lackingFiles(fill) > 0 ? byFiles : byBytes
}

// A percentage that says 100 only when it is done.
export const fillPercent = (ratio: number | null): string | null =>
  ratio === null ? null : `${ratio >= 1 ? 100 : Math.min(99, Math.floor(ratio * 100))} %`

// Whether the list is worth asking for often.
export const bucketsMoving = (buckets: Bucket[] | undefined): boolean =>
  (buckets ?? []).some(b => b.state === 'filling' || b.state === 'removing')

// ---- last sync ---------------------------------------------------------------------------------------------------------

export type LastPass = { kind: 'never' | 'running' | 'ok' | 'failed' | 'cancelled'; at: number | null }

export const lastSync = (bucket: Pick<Bucket, 'last_pass'>): LastPass => {
  const pass = bucket.last_pass
  if (!pass) return { kind: 'never', at: null }
  const at = pass.finished_at ?? pass.started_at
  if (pass.status === 'running' || pass.status === 'pending') return { kind: 'running', at: pass.started_at }
  if (pass.status === 'success') return { kind: 'ok', at }
  if (pass.status === 'cancelled') return { kind: 'cancelled', at }
  return { kind: 'failed', at }
}

// Why the bucket is behind, when its last sync says so. A paused bucket or one with limited access says it elsewhere.
export const bucketError = (bucket: Bucket): string | null => {
  if (bucket.state === 'paused') return null
  if (bucket.last_error) return bucket.last_error
  return lastSync(bucket).kind === 'failed' ? (bucket.last_pass?.error ?? null) : null
}

// ---- access ------------------------------------------------------------------------------------------------------------

type Access = NonNullable<Bucket['access']>

export const accessLabel = (access: Access | null | undefined): string => {
  if (!access) return 'Unknown'
  if (access.mode === 'full') return 'Full'
  return access.mode === 'read_only' ? 'Read-only' : 'None'
}

// Who limited it: "user:ada" and "system:storage" on the wire.
export const accessSetBy = (setBy: string | null | undefined): string | null => {
  if (!setBy) return null
  if (setBy.startsWith('user:')) return setBy.slice(5)
  return 'the server'
}

export const accessText = (access: Access | null | undefined, several: boolean): string | null => {
  if (!access || access.mode === 'full') return null
  if (access.mode === 'read_only')
    return 'Files are read from this bucket as before. Nothing is uploaded or deleted there until access is full again.'
  return several ?
      'Nothing is read from this bucket or sent to it. Files are read from this server or the vault’s other buckets.'
    : 'Nothing is read from this bucket or sent to it. Files that aren’t on this server can’t be opened.'
}

// ---- read order --------------------------------------------------------------------------------------------------------

export const READ_FIRST = 0
export const READ_LAST = 1000

export const readOrderLabel = (rank: number | null): string => {
  if (rank === null) return 'By price'
  if (rank === READ_FIRST) return 'First'
  if (rank === READ_LAST) return 'Last'
  return `Position ${rank}`
}

// ---- adding one --------------------------------------------------------------------------------------------------------

// Core's rule for a bucket's short name (requireRemoteName): the CLI also names a bucket by its number.
const SHORT_NAME = /^(?!\d+$)[a-z0-9][a-z0-9_-]{0,31}$/

export const validateShortName = (name: string, taken: string[]): string | null => {
  const clean = name.trim()
  if (!clean) return null
  if (!SHORT_NAME.test(clean))
    return 'Use up to 32 lowercase letters, digits, - or _. Start with a letter or digit, and don’t use only digits.'
  return taken.includes(clean) ? 'This vault has a bucket with that name.' : null
}

// What the whole copy costs once, or null when a part of it has no price.
export const estimateTotal = (estimate: BucketEstimate['estimate']): number | null => {
  if (estimate.unpriced) return null
  const parts = [estimate.upload.estimated_cost, ...estimate.fetched.map(part => part.estimated_cost)]
  let sum = 0
  for (const part of parts) {
    const value = part === null || part === '' ? NaN : Number(part)
    if (!Number.isFinite(value)) return null
    sum += value
  }
  return sum
}

export const isArchiveTier = (tier: string | null | undefined): boolean => tier === 'glacier' || tier === 'deep_archive'

// Backblaze keeps deleted files, hidden and billed, until a lifecycle rule removes them. The server sets none.
export const needsLifecycleRule = (provider: string | null | undefined): boolean => provider === 'Backblaze B2'

// The console's own codes, beside the daemon's: cases one of its codes doesn't tell apart.
const NOT_ENCRYPTED = 'console_not_encrypted'
const MIRROR_POLICY = 'console_mirror_policy'

// What the console can tell before it asks the server, from the vault it already has.
export const knownAddRefusal = (vault: {
  remotes?: unknown[]
  storage_layout?: string
  sync?: { strategy: string; conflict_policy: string }
}): string | null => {
  if (vault.storage_layout === 'transparent') return NOT_ENCRYPTED
  if (vault.storage_layout && vault.storage_layout !== 'opaque_v1') return 'layout_not_opaque'
  if ((vault.remotes?.length ?? 0) >= MAX_BUCKETS) return 'too_many_remotes'
  if (vault.sync?.strategy === 'mirror' && vault.sync.conflict_policy !== 'keep_local') return 'mirror_not_local'
  return null
}

// ---- taking one away ---------------------------------------------------------------------------------------------------

export interface RemovalChoices {
  fetchFirst: boolean
  archivedOk: boolean
}

export interface RemovalProblem {
  key: 'only_copy' | 'unreadable' | 'no_space' | 'trash' | 'versions' | 'archived' | 'other'
  title: string
  todo: string
  paths: string[]
  more: number
}

const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n.toLocaleString('en-US')} ${many}`)

type Part = BucketRemoval['plan']['only_copy']
const named = (part: Part) => ({ paths: part.paths, more: Math.max(0, part.files - part.paths.length) })

// What is in the way of the removal as it was asked for, and what the person can do. The server's blockers decide; its
// plan says which of the cases behind one code it is. A blocker without words here keeps the server's sentence.
export const removalProblems = (report: BucketRemoval, choices: RemovalChoices, paused: boolean): RemovalProblem[] => {
  const { plan } = report
  const codes = new Set(report.blockers.map(b => b.code))
  const out: RemovalProblem[] = []
  if (codes.has('only_copy')) {
    if (plan.only_copy.files && !choices.fetchFirst)
      out.push({
        key: 'only_copy',
        title: `${count(plan.only_copy.files, 'file is', 'files are')} only in this bucket`,
        todo: 'Wait until another bucket has them too, or download them to this server first.',
        ...named(plan.only_copy),
      })
    else if (plan.unreadable)
      out.push({
        key: 'unreadable',
        title: `${count(plan.unreadable, 'file that is', 'files that are')} only in this bucket can’t be downloaded now`,
        todo:
          paused ?
            'The bucket is paused. Resume it, then try again.'
          : 'They are archived there, or access to the bucket is off. Restore archived files with vh fs restore, or turn access on again.',
        ...named(plan.only_copy),
      })
    if (plan.trash.files)
      out.push({
        key: 'trash',
        title: `${count(plan.trash.files, 'file', 'files')} in the trash ${plan.trash.files === 1 ? 'is' : 'are'} only in this bucket`,
        todo: 'Restore them, or wait until the next sync has emptied the trash.',
        ...named(plan.trash),
      })
    if (plan.versions)
      out.push({
        key: 'versions',
        title: `${count(plan.versions, 'earlier version of a file is', 'earlier versions of files are')} only in this bucket`,
        todo: 'Restore the ones you need from the file’s history, or delete them.',
        paths: [],
        more: 0,
      })
  }
  if (codes.has('fetch_no_space'))
    out.push({
      key: 'no_space',
      title: 'The files don’t fit on this server',
      todo: 'Free some space or raise the vault’s quota, or wait until another bucket has them.',
      paths: [],
      more: 0,
    })
  if (codes.has('only_archived_copies'))
    out.push({
      key: 'archived',
      title: `${count(plan.only_archived.files, 'file', 'files')} would be left only as archived copies`,
      todo: 'Opening one would need a restore first. That takes hours and is billed. Accept that below, or restore them first.',
      ...named(plan.only_archived),
    })
  if (!out.length && report.blockers.length)
    for (const blocker of report.blockers) out.push({ key: 'other', title: blocker.message, todo: '', paths: [], more: 0 })
  return out
}

// ---- refusals ----------------------------------------------------------------------------------------------------------

export interface RefusalText {
  text: string
  // Something to open, or a command only the server's terminal offers.
  link?: { label: string; href: string }
  command?: string
  // The server's own sentence says more than the console can (what the provider answered).
  detail?: boolean
}

// A refusal's code in plain words, with what to do about it. Null: the code isn't one of these, and the server's own
// sentence is shown.
export const bucketRefusal = (code: string | null | undefined, vaultId: number): RefusalText | null => {
  const settings = `/vaults/${vaultId}/settings`
  switch (code) {
    case NOT_ENCRYPTED:
      return { text: 'Only an encrypted vault can be in several buckets. This one stores its files in the bucket unencrypted.' }
    case 'layout_not_opaque':
      return {
        text: 'This vault still uses an older layout that names files in the bucket. Convert it on the server first, then it can have more buckets:',
        command: `vh vault migrate-layout ${vaultId}`,
      }
    case 'too_many_remotes':
      return { text: `A vault can be in ${MAX_BUCKETS} buckets at most. Remove one first.` }
    case 'mirror_not_local':
    case MIRROR_POLICY:
      return {
        text: MIRROR_NEEDS_LOCAL,
        link: { label: 'Open sync settings', href: `/vaults/${vaultId}/sync` },
      }
    case 'key_rotation_running':
      return { text: 'The vault’s key is being changed. Try again when that has finished.' }
    case 'key_salvage_running':
      return { text: 'The vault’s keys are being repaired. Try again when that has finished.' }
    case 'layout_migration_running':
      return { text: 'The vault’s files are being converted in the bucket. Try again when that has finished.' }
    case 'attach_running':
      return { text: 'The vault is still moving to its first bucket. Try again when that has finished.' }
    case 'detach_running':
      return { text: 'A bucket is being removed from this vault. Try again when that has finished.' }
    case 'vault_replicated':
      return { text: 'Other servers use this vault’s bucket too. Only a vault that this server alone writes can have several buckets.' }
    case 'event_sync_active':
      return { text: 'Turn off event-driven sync first. It works with one bucket only.', link: { label: 'Event-driven sync', href: `${settings}#event-sync` } }
    case 'provider_versioning':
      return {
        text: 'This vault keeps earlier versions of files in its bucket. That works with one bucket only. Choose local snapshots, or turn recovery off, first.',
        link: { label: 'Recovery settings', href: `${settings}#recovery` },
      }
    case 'version_backlog':
      return { text: 'Earlier versions of files are still being sent to the bucket. Try again after the next sync.' }
    case 'managed_storage':
      return { text: 'This vault is in managed storage, which decides where it is kept.', link: { label: 'Managed storage', href: '/managed-storage' } }
    case 'read_grants':
      return { text: 'Someone else may read this vault’s bucket directly. Take those read grants back first.', command: `vh vault read-grant list --vault ${vaultId}` }
    case 'sync_conflicts_open':
      return { text: 'Some files have open sync conflicts. Decide them first.', link: { label: 'Sync conflicts', href: '/sync-conflicts' } }
    case 'bucket_in_use':
      return { text: 'A vault uses this bucket already. Choose another, empty one.' }
    case 'bucket_not_empty':
      return { text: 'This bucket isn’t empty. Choose an empty one. Deleted files that the provider still keeps count too.' }
    case 'bucket_holds_this_vault':
      return { text: 'This bucket holds a copy of this vault already. It can’t be connected again yet. Nothing in it was changed. Choose an empty bucket.' }
    case 'bucket_protected':
      return { text: 'This bucket is protected. Vaulthalla won’t use it.' }
    case 'bucket_listing_failed':
      return { text: 'The bucket can’t be read with this credential. Check the bucket’s name and what the credential may do.', detail: true }
    case 'bucket_probe_failed':
      return { text: 'The bucket didn’t pass a write test. Check that the credential may write and delete there.', detail: true }
    case 'bucket_capability_insufficient':
      return { text: 'This provider can’t hold the vault’s index safely. Turn on versioning for the bucket, or choose another provider.', detail: true }
    case 'last_remote':
      return { text: 'This is the vault’s only bucket now. To stop using it, detach it: the vault then keeps all its files on this server.' }
    case 'several_remotes_unsupported':
      return { text: 'This vault is in several buckets. That works with one bucket only. Remove the others first.', link: { label: 'Buckets', href: `${settings}#remote-storage` } }
    case 'remote_required':
      return { text: 'This vault is in several buckets. Choose which one you mean.', link: { label: 'Buckets', href: `${settings}#remote-storage` } }
    case 'remote_not_found':
      return { text: 'That bucket isn’t part of the vault any more.' }
    case 'only_copy':
      return { text: 'Something is only in this bucket. Look at the list again: it has changed.' }
    case 'only_archived_copies':
      return { text: 'Some files would be left only as archived copies. Look at the list again: it has changed.' }
    case 'fetch_no_space':
      return { text: 'The files that are only in this bucket don’t fit on this server.' }
    case 'step_up_required':
      return { text: 'You didn’t confirm it’s you, so nothing was changed.' }
    default:
      return null
  }
}
