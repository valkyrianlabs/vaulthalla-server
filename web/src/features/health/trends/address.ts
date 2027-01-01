// The trend explorer in the address: ?trend=<series>&range=7d&with=<another series>. Pure: see address.test.ts.
export const RANGES = [
  { id: '1h', hours: 1, label: '1 hour', words: 'the last hour' },
  { id: '24h', hours: 24, label: '24 hours', words: 'the last 24 hours' },
  { id: '7d', hours: 168, label: '7 days', words: 'the last 7 days' },
  { id: '30d', hours: 720, label: '30 days', words: 'the last 30 days' },
] as const
export type RangeId = (typeof RANGES)[number]['id']
export const DEFAULT_RANGE: RangeId = '24h'

export interface Explored {
  trend: string
  range: RangeId
  with: string | null
}

export const exploredIn = (params: Pick<URLSearchParams, 'get'>): Explored | null => {
  const trend = params.get('trend')
  if (!trend) return null
  const other = params.get('with')
  return { trend, range: RANGES.find(r => r.id === params.get('range'))?.id ?? DEFAULT_RANGE, with: other && other !== trend ? other : null }
}

// The same address with this in it, or without it. Whatever else the address carries stays.
export const explorerHref = (href: string, explored: Explored | null): string => {
  const url = new URL(href)
  for (const key of ['trend', 'range', 'with']) url.searchParams.delete(key)
  if (explored) {
    url.searchParams.set('trend', explored.trend)
    if (explored.range !== DEFAULT_RANGE) url.searchParams.set('range', explored.range)
    if (explored.with && explored.with !== explored.trend) url.searchParams.set('with', explored.with)
  }
  return url.toString()
}
