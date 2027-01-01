// Counts put into steps for bars. Apart from time.ts, whose rest only the charts need. Pure: see time.test.ts.
import type { Sample } from './time.ts'

const MINUTE = 60
const HOUR = 3600

// Counts in steps one can read as bars: half hours in a day, three hours in a week, half days in a month, each from the viewer's
// midnight. A point's time ends at `t`. A step nobody recorded is left out, which is not the same as none.
export const binned = (points: Sample[], until: number, hours: number): Sample[] => {
  const step = hours <= 1 ? 5 * MINUTE : hours <= 24 ? 30 * MINUTE : hours <= 168 ? 3 * HOUR : 12 * HOUR
  const start = until - hours * HOUR
  const zero = new Date(start * 1000).setHours(0, 0, 0, 0) / 1000
  const bins = new Map<number, number>()
  for (const p of points) {
    const at = zero + Math.floor((p.t - 1 - zero) / step) * step
    bins.set(at, (bins.get(at) ?? 0) + p.v)
  }
  return [...bins]
    .sort(([a], [b]) => a - b)
    .map(([at, v]) => {
      const [from, to] = [Math.max(at, start), Math.min(at + step, until)]
      return { t: (from + to) / 2, v, from, to }
    })
}
