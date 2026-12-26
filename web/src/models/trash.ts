// A vault's trash (daemon: ops/Trash.hpp, .claude/context/trash.md): how long files wait there, and what bringing one
// back takes.

import type { WsModels } from '../util/generated/wsContract.ts'

export type TrashKeep = WsModels['TrashKeep']
export type TrashItem = WsModels['TrashItem']
export type TrashListing = WsModels['TrashListing']

const HOUR = 3600
const DAY = 24 * HOUR
const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`

// "7 days", "12 hours", "90 minutes": exact where the setting is a whole number of a unit.
export const keepText = (seconds: number) =>
  seconds <= 0 ? 'no time'
  : seconds >= 2 * DAY && seconds % DAY === 0 ? count(seconds / DAY, 'day')
  : seconds % HOUR === 0 ? count(seconds / HOUR, 'hour')
  : count(Math.max(1, Math.round(seconds / 60)), 'minute')

// How long a file still has, rounded down: never more than it has.
export const leftText = (seconds: number | null | undefined) => {
  if (seconds === null || seconds === undefined) return null
  if (seconds <= 0) return 'Goes with the next sync'
  if (seconds < 60) return 'Under a minute left'
  if (seconds < HOUR) return `${count(Math.floor(seconds / 60), 'minute')} left`
  if (seconds < 2 * DAY) return `${count(Math.floor(seconds / HOUR), 'hour')} left`
  return `${count(Math.floor(seconds / DAY), 'day')} left`
}

// Before deleting: what can still be undone. A vault another server is in charge of follows that server's time.
export const deletedText = (keep: Pick<TrashKeep, 'seconds' | 'managed_by'>) =>
  keep.managed_by ? 'Deleted files wait in the trash of the server in charge of this vault.'
  : keep.seconds <= 0 ? 'This vault has no trash, so this can’t be undone.'
  : `Deleted files can be restored from the trash for ${keepText(keep.seconds)}.`

export const causeText = (item: Pick<TrashItem, 'cause' | 'trashed_by'> & { earlier_content?: boolean }) =>
  item.cause === 'sync' ? `${item.earlier_content ? 'Replaced' : 'Removed'} by sync`
  : `${item.cause === 'replaced' ? 'Replaced' : 'Deleted'}${item.trashed_by ? ` by ${item.trashed_by}` : ''}`

// What a restore takes, when the content isn't simply here. `cost` is a list price the daemon worked out.
export const contentText = (item: Pick<TrashItem, 'content' | 'bucket' | 'cost'>) => {
  const bucket = item.bucket ? `the bucket “${item.bucket}”` : 'the bucket'
  switch (item.content) {
    case 'here':
      return null
    case 'bucket':
      return `Only in ${bucket}${item.cost ? `: restoring downloads it, about ${item.cost}` : ': restoring downloads it'}`
    case 'archived':
      return `Archived in ${bucket}: it comes back at once, but its content has to be fetched from the archive before it opens`
    default:
      return 'Its content is gone'
  }
}

// What a file held until it was replaced can go back into it, or come back beside it.
export const contentNote = (item: Pick<TrashItem, 'earlier_content' | 'file' | 'path'>) =>
  !item.earlier_content ? null
  : !item.file ? 'What this file held before it was replaced. The file itself is gone, so it comes back as a file of its own.'
  : `What this file held before it was replaced.${item.file === item.path ? '' : ` The file is now ${item.file}.`}`

export const KEEP_CHOICES: readonly { seconds: number; label: string }[] = [
  { seconds: 0, label: 'No trash' },
  { seconds: HOUR, label: '1 hour' },
  { seconds: 12 * HOUR, label: '12 hours' },
  { seconds: DAY, label: '24 hours' },
  { seconds: 3 * DAY, label: '3 days' },
  { seconds: 7 * DAY, label: '7 days' },
  { seconds: 30 * DAY, label: '30 days' },
  { seconds: 90 * DAY, label: '90 days' },
  { seconds: 365 * DAY, label: '1 year' },
]

// The choices this vault may have, with the one it has now (set with vh to something else) among them.
export const keepChoices = (keep: TrashKeep) => {
  const offered = KEEP_CHOICES.filter(c => c.seconds >= keep.least_seconds)
  const own = keep.setting_seconds
  if (own !== null && own !== undefined && !offered.some(c => c.seconds === own))
    offered.push({ seconds: own, label: keepText(own) })
  return offered.sort((a, b) => a.seconds - b.seconds)
}
