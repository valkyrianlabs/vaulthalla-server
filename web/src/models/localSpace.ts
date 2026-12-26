// What of an S3 vault stays on this server's disk (daemon: ops/FsLocal.hpp, design/storage/several-buckets.md section 5):
// "Store on disk" and "Store in cloud" in a hybrid vault, "Keep on server" and "Free server space" in a cache one, their job, and
// the vault's limit. The wording is about the server's disk. Finder's "Keep Downloaded" is about a Mac.

import type { WsModels } from '../util/generated/wsContract.ts'

export type LocalJob = WsModels['FsLocalJob']
export type LocalStatus = WsModels['FsLocalStatus']
export type KeepReport = WsModels['FsKeepSet']
export type FreeReport = WsModels['FsFree']
export type CloudReport = WsModels['FsStoreInCloud']
export type HybridReview = WsModels['SyncHybridReview']
export type RemoteCopy = WsModels['FsRemoteCopy']
export interface Count {
  files: number
  bytes: number
}
export interface StayGroup extends Count {
  reason: string
  text?: string
  remote?: string | null
  paths?: string[]
}

export const ZERO: Count = { files: 0, bytes: 0 }
export const plus = (a: Count, b: Count): Count => ({ files: a.files + b.files, bytes: a.bytes + b.bytes })
export const sum = (counts: Count[]) => counts.reduce(plus, ZERO)
export const files = (n: number) => `${n.toLocaleString('en-US')} ${n === 1 ? 'file' : 'files'}`

// ---------- why a file stays ----------

// Each reads after "stays:" and alone. `b` names the bucket.
const REASONS: Readonly<Record<string, (b: string) => string>> = {
  not_cache: () => 'This vault always keeps all of its files on this server',
  stored_on_disk: () => 'Stored on disk',
  readable_names: () => 'The bucket holds the files under their own names, where other programs can change them',
  mirrored: () => 'This vault is mirrored with another server, which needs the files on this one',
  local_versioning: () => 'Earlier versions of files are kept on this server',
  buckets_changing: () => 'A bucket of this vault is being added, removed or converted',
  key_rotation: () => 'The vault’s key is being changed',
  kept: () => 'Kept on this server by a setting',
  unfinished_upload: () => 'Still being uploaded',
  open: () => 'Open right now',
  conflict: () => 'A sync conflict is waiting for a decision',
  version_backlog: () => 'Earlier versions are still being sent to the bucket',
  not_uploaded: b => `${b} doesn’t have the current content yet`,
  bucket_filling: b => `${b} is still being filled`,
  bucket_paused: b => `${b} is paused`,
  bucket_restricted: b => `Access to ${b} is restricted`,
  not_published: b => `${b}’s own list of the vault’s files isn’t up to date yet`,
  archived: () => 'Every copy in the buckets is archived, so opening one would take hours',
  archived_not_agreed: () => 'Every copy in the buckets is archived, and nobody agreed to that yet. Choose “Store in cloud” again to do so',
  changed_in_bucket: b => `The copy in ${b} is gone, or isn’t what was stored`,
  unproven: b => `The copy in ${b} couldn’t be checked`,
  unreachable: b => `${b} can’t be reached now`,
  budget: () => 'The vault’s cost limit leaves no room to check the buckets',
  snapshot: () => 'A snapshot or an earlier version uses the same data, so freeing it gains nothing',
  damaged: () => 'The copy on this server is damaged',
  opened_lately: () => 'Opened or downloaded lately, so it stays a while',
  previews: () => 'Its preview is still being made',
  changed: () => 'Changed while it was being checked',
  busy: () => 'The vault is busy with something else',
}

export const reasonText = (stay: { reason: string; text?: string; remote?: string | null }) => {
  const known = REASONS[stay.reason]
  if (known) return known(stay.remote ? `Bucket “${stay.remote}”` : 'A bucket')
  const text = stay.text ?? 'It has to stay for now'
  return text[0].toUpperCase() + text.slice(1)
}

// These hold until somebody changes the vault; the others pass by themselves.
const LASTING = new Set(['not_cache', 'readable_names', 'mirrored', 'local_versioning'])
export const neverFrees = (status: LocalStatus) => Boolean(status.cannot && LASTING.has(status.cannot.reason))

export const cannotText = (reason: string) =>
  reason === 'not_cache' ? 'This vault always keeps all of its files on this server. A hybrid vault can store some in the cloud only.'
  : reason === 'readable_names' ? 'Files can’t leave this server: the bucket holds them under their own names, where other programs can change or delete them.'
  : reason === 'mirrored' ? 'Files can’t leave this server: the vault is mirrored with another server, which needs them here.'
  : reason === 'local_versioning' ? 'Files can’t leave this server while it keeps earlier versions of them (File recovery).'
  : `Nothing can be freed now: ${lower(reasonText({ reason }))}.`

const lower = (text: string) => text[0].toLowerCase() + text.slice(1)

// ---------- stored in the cloud ----------

// Asking again would change nothing.
export const inCloudAlready = (r: Pick<CloudReport, 'archived'> & { view: Pick<CloudReport['view'], 'store' | 'archived_ok'> }) =>
  r.view.store === 'cloud' && (!r.archived || Boolean(r.view.archived_ok))

// null: not known for a part of it.
export const sumCosts = (costs: (string | null)[]) =>
  costs.reduce<number | null>((all, cost) => (all === null || cost === null || !Number.isFinite(Number(cost)) ? null : all + Number(cost)), 0)

// ---------- several items as one report ----------

export const mergeStays = (reports: { stays: StayGroup[] }[]): StayGroup[] => {
  const out = new Map<string, StayGroup>()
  for (const stay of reports.flatMap(r => r.stays)) {
    const key = `${stay.reason}|${stay.remote ?? ''}`
    const seen = out.get(key)
    out.set(key, seen ? { ...seen, ...plus(seen, stay), paths: [...(seen.paths ?? []), ...(stay.paths ?? [])].slice(0, 20) } : { ...stay })
  }
  return [...out.values()].sort((a, b) => b.bytes - a.bytes)
}

export interface SourceSum extends Count {
  name: string
  cost: number | null
}
export const mergeSources = (reports: Pick<KeepReport, 'sources'>[]): SourceSum[] => {
  const out = new Map<string, SourceSum>()
  for (const s of reports.flatMap(r => r.sources)) {
    const cost = s.cost === null ? null : Number(s.cost)
    const seen = out.get(s.name)
    out.set(s.name, {
      name: s.name,
      ...plus(seen ?? ZERO, s),
      cost: cost === null || !Number.isFinite(cost) || seen?.cost === null ? null : (seen?.cost ?? 0) + cost,
    })
  }
  return [...out.values()].sort((a, b) => b.bytes - a.bytes)
}

// null: not known for a part of it.
export const totalCost = (sources: SourceSum[]) =>
  sources.reduce<number | null>((all, s) => (all === null || s.cost === null ? null : all + s.cost), 0)

// ---------- the job ----------

export const running = (job: LocalJob | null | undefined): job is LocalJob => Boolean(job && job.finished_at === null)

export const jobTitle = (job: LocalJob) => {
  const name = job.path === '/' ? 'the whole vault' : `“${job.path.split('/').filter(Boolean).at(-1)}”`
  return job.kind === 'keep' ? `Getting ${name} onto this server` : `Freeing this server’s disk of ${name}`
}

export const jobRatio = (job: LocalJob) => (job.total.bytes > 0 ? job.done.bytes / job.total.bytes : null)

// ---------- a file's copies ----------

export const copyState = (copy: RemoteCopy): { text: string; tone: 'ok' | 'warn' | 'danger' | 'info' } =>
  copy.state === 'behind' ? { text: 'Has an older version', tone: 'warn' }
  : copy.state === 'pending' ? { text: 'Not uploaded yet', tone: 'info' }
  : copy.state === 'missing' ? { text: 'Missing', tone: 'danger' }
  : copy.archive === 'archived' ? { text: 'Up to date, archived', tone: 'info' }
  : copy.archive === 'restoring' ? { text: 'Up to date, being restored', tone: 'info' }
  : { text: 'Up to date', tone: 'ok' }

// ---------- the limit ----------

export type LimitState = 'none' | 'unchecked' | 'met' | 'waiting' | 'unmet'
// waiting: files on their way to the buckets still have to stay, and go by themselves. unmet: somebody has to change
// something.
export const limitState = (status: LocalStatus): LimitState =>
  status.limit_bytes === null ? 'none'
  : !status.checked ? 'unchecked'
  : status.checked.on_disk_bytes <= status.limit_bytes ? 'met'
  : status.checked.stays.length ? 'unmet'
  : 'waiting'
