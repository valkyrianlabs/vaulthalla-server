// When something was, and since when a finding is open. Apart from evidence.ts, which the overview's first load does without. Pure:
// see evidence.test.ts.
import { formatDateTime, formatDuration } from '../../../lib/format.ts'

const clock = new Intl.DateTimeFormat(undefined, { timeStyle: 'short' })

// A moment of today is a time of day, any other a date.
export const momentText = (epoch: number, now = Date.now()) => {
  const at = new Date(epoch * 1000)
  return at.toDateString() === new Date(now).toDateString() ? clock.format(at) : formatDateTime(epoch)
}

// "Open since 01:12, 11 h 48 min"
export const openText = (openedAt: number, now = Date.now()) => {
  const seconds = Math.max(0, now / 1000 - openedAt)
  return `Open since ${momentText(openedAt, now)}, ${seconds < 60 ? 'less than a minute' : formatDuration(Math.floor(seconds / 60) * 60)}`
}

// Since when a finding is open (capability `health.evidence`); null where an older server doesn't say.
export const openedAtOf = (finding: object): number | null => {
  const at = (finding as { opened_at?: unknown }).opened_at
  return typeof at === 'number' && Number.isFinite(at) ? at : null
}
