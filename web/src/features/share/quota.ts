// What a server says when it hands out a linked server's links, has a quota for that, and no room for this one (design/sharing/proxy-mirror.md
// "The quota"): in a header of every such answer, so that a HEAD says it too.
import { formatBytes, parseDate } from '../../lib/format.ts'

export type QuotaPeriod = '1d' | '1w' | '1m'

export interface Shortage {
  needs: number
  left: number
  volume: number
  period: QuotaPeriod
  // Unix seconds; null: it can never fit, with the setting that server has.
  room: number | null
  upload: boolean
  reference: string
}

export const QUOTA_HEADER = 'x-vaulthalla-quota'
export const QUOTA_REFUSED = 'The server’s share quota has no room for it.'

const PER: Record<QuotaPeriod, string> = { '1d': 'day', '1w': 'week', '1m': 'month' }
export const perPeriod = (period: string) => `per ${PER[period as QuotaPeriod] ?? 'day'}`

// "needs=677000000000; left=412000000000; volume=…; period=1d; reference=7F3K-92QD; upload=1; room=1798300000"
export const shortageFrom = (header: string | null | undefined): Shortage | null => {
  if (!header) return null
  const said = new Map(header.split(';').map(part => part.trim().split('=', 2) as [string, string]))
  const bytes = (name: string) => (/^\d{1,16}$/.test(said.get(name) ?? '') ? Number(said.get(name)) : null)
  const needs = bytes('needs')
  const left = bytes('left')
  const volume = bytes('volume')
  const period = said.get('period') ?? ''
  if (needs === null || left === null || !volume || !(period in PER)) return null
  return { needs, left, volume, period: period as QuotaPeriod, room: bytes('room'), upload: said.get('upload') === '1', reference: (said.get('reference') ?? '').slice(0, 16) }
}

const time = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' })
const soon = new Intl.DateTimeFormat(undefined, { weekday: 'long', hour: 'numeric', minute: '2-digit' })
const later = new Intl.DateTimeFormat(undefined, { weekday: 'long', day: 'numeric', month: 'long', hour: 'numeric', minute: '2-digit' })

// The hour it says is when an hour of traffic falls out of the period, so "about" is meant.
const when = (room: Date, now: number) => {
  const days = (new Date(room).setHours(0, 0, 0, 0) - new Date(now).setHours(0, 0, 0, 0)) / 86_400_000
  if (days < 1) return `${time.format(room)} today`
  return days < 1.5 ? `${time.format(room)} tomorrow` : (days < 6 ? soon : later).format(room)
}

export const shortageText = (s: Shortage, server: string, now = Date.now()) => {
  const what = s.upload ? 'upload' : 'download'
  const room = s.room === null ? null : parseDate(s.room)
  return {
    title: s.room === null ? `This ${what} is bigger than the server’s share quota` : `This ${what} can’t start: the server’s share quota is used up`,
    numbers: `It needs ${formatBytes(s.needs)}. ${server} has ${formatBytes(s.left)} left of ${formatBytes(s.volume)} ${perPeriod(s.period)}.`,
    next:
      room ?
        `There should be room from about ${when(room, now)}. ${s.upload ? 'Send it again then.' : 'The link still works: come back then.'}`
      : `With this setting it can never start. The administrator has to raise the quota first.`,
    // For whoever runs that server: all it takes to find it in the log and to change it.
    admin: `Share quota reached on ${server}. ${s.upload ? 'Upload' : 'Download'} of ${formatBytes(s.needs)} refused, ${formatBytes(s.left)} of ${formatBytes(s.volume)} (1 ${PER[s.period]}) left.\nSetting: sharing.max_share_bandwidth_volume. Reference: ${s.reference}`,
  }
}
