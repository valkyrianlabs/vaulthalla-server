// What became of the downloads of a share link or a gift (design/sharing/transfers.md), in words.
import type { WsModels } from '@/util/generated/wsContract'
import type { Tone } from '@/lib/tone'
import { describeAgent } from '../../lib/agent.ts'
import { formatBytes, formatDateTime, formatRelative } from '../../lib/format.ts'
import { perPeriod } from '../share/quota.ts'

export type Transfer = WsModels['ShareTransfer']
export type Transfers = WsModels['ShareTransfers']
export type TransferNotice = WsModels['ShareTransferNotice']

export const TRANSFER_STATE: Record<Transfer['state'], { label: string; tone: Tone }> = {
  running: { label: 'Downloading', tone: 'info' },
  interrupted: { label: 'Interrupted', tone: 'warn' },
  complete: { label: 'Complete', tone: 'ok' },
}

const REASONS: Record<NonNullable<Transfer['reason']>, string> = {
  left: 'Their connection was closed, or it broke off.',
  stalled: 'Their computer took nothing for too long. It may have gone to sleep.',
  link_closed: 'The link was paused, ended or changed.',
  server_stopped: 'This server was stopped or restarted.',
  unreadable: 'A file couldn’t be read. Look at the server’s log.',
}
export const reasonText = (t: Transfer) => (t.reason ? REASONS[t.reason] : '')

// Whole percent, and 100 only for all of it.
export const percentOf = (t: Pick<Transfer, 'sent_bytes' | 'size_bytes' | 'state'>) =>
  t.state === 'complete' || t.size_bytes === 0 ? 100 : Math.min(99, Math.floor((100 * t.sent_bytes) / t.size_bytes))

export const whoOf = (t: Transfer) => t.email ?? `Somebody with ${t.user_agent ? describeAgent(t.user_agent) : 'an unknown program'}`

const timeLeft = (t: Transfer) => {
  if (!t.speed) return ''
  const seconds = (t.size_bytes - t.sent_bytes) / t.speed
  if (seconds < 60) return 'less than a minute left'
  if (seconds < 3600) return `about ${Math.round(seconds / 60)} min left`
  if (seconds < 36 * 3600) return `about ${Math.round(seconds / 3600)} h left`
  return `about ${Math.round(seconds / 86_400)} days left`
}

// One line: how far, how fast, or since when.
export const progressText = (t: Transfer, now = Date.now()) => {
  const sent = `${percentOf(t)}% of ${formatBytes(t.size_bytes)}`
  switch (t.state) {
    case 'running':
      return [sent, t.speed ? `${formatBytes(t.speed)}/s` : 'waiting', timeLeft(t)].filter(Boolean).join(' · ')
    case 'interrupted':
      return `stopped at ${sent}, ${formatRelative(t.ended_at ?? t.moved_at, '', now)}`
    case 'complete':
      return `all of it (${formatBytes(t.size_bytes)}), ${formatDateTime(t.ended_at)}`
  }
}

// A download or an upload that a linked server refused for its quota: `server` is whose administrator can help.
export type Refused = NonNullable<Transfers['refused']>
export const refusedText = (r: Refused, server: string) => ({
  title: `${r.upload ? 'An upload' : 'A download'} was refused at ${server}`,
  text: `It needed ${formatBytes(r.needs)}, and the share quota there had ${formatBytes(r.left)} of ${formatBytes(r.volume)} ${perPeriod(r.period)} left. ${
    r.room ? `There is room from about ${formatDateTime(r.room)}.` : 'With that quota it can never start.'
  } Reference: ${r.reference}.`,
})

export const anyRunning = (all: (Transfers | undefined)[]) => all.some(t => t && t.running > 0)

// What its sender is told when it happens.
export const noticeText = (n: TransferNotice): { title: string; text: string } => {
  const what = n.share_name || n.transfer.name
  const who = n.transfer.email ?? 'Somebody'
  return n.kind === 'complete' ?
      { title: `“${what}” was downloaded`, text: `${who} has all of it.` }
    : { title: `A download of “${what}” stopped`, text: `${who} got ${percentOf(n.transfer)}% and hasn’t gone on for half an hour. As long as the link works, it goes on where it stopped.` }
}
