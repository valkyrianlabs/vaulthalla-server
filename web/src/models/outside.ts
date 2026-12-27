// What changed in a bucket without Vaulthalla, and what this server kept of it (daemon: ops/Outside.hpp,
// .claude/context/outside-changes.md): the words of the section "Changed outside Vaulthalla". Facts first; the friendly
// line comes only with small events, never with a large loss.

import type { WsModels } from '../util/generated/wsContract.ts'

export type OutsideEvent = WsModels['OutsideEvent']
export type OutsideFile = WsModels['OutsideFiles']['files'][number]
export interface OutsideOften {
  vault_id: number
  vault_name: string
  events: number
}
export type OutsideDecision = 'keep' | 'mine' | 'theirs'

const count = (n: number) => n.toLocaleString('en-US')
export const filesText = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`
const files = filesText
const were = (n: number) => (n === 1 ? 'was' : 'were')
const list = (parts: string[]) =>
  parts.length < 2 ? (parts[0] ?? '') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`

type Counts = Pick<OutsideEvent, 'files' | 'changed' | 'deleted' | 'both' | 'large' | 'share'>

export const headline = (e: Counts) => {
  const what = e.deleted === e.files ? `${files(e.files)} ${were(e.files)} deleted in this bucket` : `${files(e.files)} changed in this bucket`
  if (!e.large) return `${what}, and it wasn’t us.`
  return `${what}, not through Vaulthalla.${e.share !== null ? ` That is ${Math.max(1, Math.round(e.share))}% of this vault.` : ''}`
}

// What the headline leaves out: which kinds, when there is more than one.
export const kinds = (e: Counts) => {
  const parts = [
    e.changed ? `${count(e.changed)} ${e.changed === 1 ? 'has' : 'have'} new content` : '',
    e.deleted ? `${count(e.deleted)} ${were(e.deleted)} deleted` : '',
    e.both ? `${count(e.both)} ${were(e.both)} changed here as well, and the later version won` : '',
  ].filter(Boolean)
  return parts.length > 1 || e.both ? `${list(parts)}.` : ''
}

export const keptText = (e: Pick<OutsideEvent, 'kept_files' | 'kept_bytes' | 'files' | 'large'>, size: (bytes: number) => string) => {
  if (!e.kept_files) return 'There is no earlier version of them on this server.'
  const which = e.kept_files === 1 ? 'your version' : e.kept_files < e.files ? `your versions of ${files(e.kept_files)}` : 'your versions'
  return e.large ? `${which[0].toUpperCase()}${which.slice(1)} ${e.kept_files === 1 ? 'is' : 'are'} still here: ${size(e.kept_bytes)}.`
    : `We followed along and kept ${which}: ${size(e.kept_bytes)}.`
}

export const missingText = (e: Pick<OutsideEvent, 'not_here' | 'not_fetched' | 'let_go'>) =>
  [
    e.not_here ? `${files(e.not_here)} ${were(e.not_here)} only in the bucket, so there was nothing here to keep.` : '',
    e.not_fetched ? `The bucket’s version of ${files(e.not_fetched)} could not be kept. Yours is the later one and stayed.` : '',
    e.let_go ? `${e.let_go === 1 ? 'One of your versions' : `${count(e.let_go)} of your versions`} had to make room. The bucket’s version stands there.` : '',
  ].filter(Boolean)

export const untilText = (e: Pick<OutsideEvent, 'ends_at' | 'held' | 'limit_bytes' | 'kept_files'>, size: (bytes: number) => string) =>
  !e.kept_files ? ''
  : e.held ? 'They stay until somebody decides, as asked, or until this server needs the room.'
  : e.ends_at === null ? 'They stay until you decide, or until this server needs the room.'
  : `That is more than the ${size(e.limit_bytes)} this server keeps for such changes, so they can’t stay for good.`

// Said before anybody clicks: the trash may not have room for what "Keep the changes" puts there.
export const trashText = (e: Pick<OutsideEvent, 'trash_room_bytes' | 'kept_bytes' | 'kept_files'>, size: (bytes: number) => string) => {
  if (e.trash_room_bytes === null || !e.kept_files) return ''
  if (!e.trash_room_bytes) return 'The trash has no room for your versions: if you keep the changes, they are gone.'
  return `The trash can take only ${size(e.trash_room_bytes)} of the ${size(e.kept_bytes)}: if you keep the changes, the rest is gone.`
}
export const holdText = (e: Pick<OutsideEvent, 'free_bytes' | 'kept_bytes' | 'ends_at' | 'can_hold'>, size: (bytes: number) => string) =>
  e.ends_at !== null && e.can_hold && e.free_bytes !== null
    ? `Kept until you decide, they take ${size(e.kept_bytes)} on this server. It has ${size(e.free_bytes)} free.`
    : ''

const JABS = [
  'Going around Vaulthalla works, but it’s a bit of a tightrope.',
  'The back door works, too. The front door has a safety net.',
  'We don’t mind. A postcard next time would be nice.',
]
export const jab = (e: Pick<OutsideEvent, 'id' | 'large' | 'ends_at'>) => (e.large || e.ends_at !== null ? '' : JABS[e.id % JABS.length])

export const WHAT: Record<OutsideFile['what'], string> = { changed: 'New content', deleted: 'Deleted', both: 'Changed on both sides' }

export const fileNote = (f: Pick<OutsideFile, 'state' | 'now' | 'what' | 'in_between'>) =>
  f.state === 'not_here' ? 'Only the bucket had it: nothing here to keep.'
  : f.state === 'not_fetched' ? 'Yours is the later one and stayed. The bucket’s could not be kept.'
  : f.state === 'let_go' ? f.now === 'server' ? 'Yours is the later one and stayed. The bucket’s had to make room.' : 'Your version had to make room.'
  : f.now === 'server' ? 'Yours is the later one and stayed. The bucket’s is kept as well.'
  : f.in_between ? `${count(f.in_between)} more ${f.in_between === 1 ? 'version' : 'versions'} from the bucket in between.`
  : ''

export const adviceText = (o: Pick<OutsideOften, 'vault_name' | 'events'>) =>
  `The bucket of ${o.vault_name} was changed without Vaulthalla ${count(o.events)} times in the last 30 days. If another program fills it, Keep remote fits better than Automatic; if only Vaulthalla should write there, Keep local does.`

// Worth a banner on every page: much of a vault, or the kept versions have an end.
export const isPressing = (e: Pick<OutsideEvent, 'large' | 'ends_at' | 'kept_files'>) => e.large || (e.ends_at !== null && e.kept_files > 0)
// Hidden once, it comes back when there is another event, or an end that wasn't there.
export const alarmKey = (events: Pick<OutsideEvent, 'id' | 'ends_at'>[]) => events.map(e => `${e.id}${e.ends_at === null ? '' : '!'}`).join(' ')
export const alarmText = (events: Pick<OutsideEvent, 'files' | 'vault_name' | 'ends_at' | 'kept_files'>[], now: number) => {
  const first = events.filter(e => e.ends_at !== null && e.kept_files).sort((a, b) => (a.ends_at ?? 0) - (b.ends_at ?? 0))[0]
  const what = events.length === 1
    ? `${files(events[0].files)} of the vault ${events[0].vault_name} ${were(events[0].files)} changed or deleted in the bucket, not through Vaulthalla.`
    : `Many files of ${count(new Set(events.map(e => e.vault_name)).size)} ${new Set(events.map(e => e.vault_name)).size === 1 ? 'vault' : 'vaults'} were changed or deleted in the bucket, not through Vaulthalla.`
  if (!first) return what
  const hours = Math.floor(Math.max(0, (first.ends_at ?? 0) - now) / 3600)
  return `${what} The versions from before are gone in ${hours < 1 ? 'less than an hour' : hours === 1 ? 'an hour' : `${hours} hours`} unless you decide.`
}

// The badge on the Sync entry and the page's title.
export const waitingText = (n: number) => (n === 1 ? 'one change made outside Vaulthalla to look at' : `${count(n)} changes made outside Vaulthalla to look at`)
