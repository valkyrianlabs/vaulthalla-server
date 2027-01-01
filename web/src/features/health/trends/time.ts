// Time on a chart: where its ticks go, what is missing and what the numbers were. Pure: see time.test.ts.
import { sparkRuns } from '../../../components/ui/sparklineShape.ts'

export interface Sample {
  t: number
  v: number
  // The lowest, average and highest value in the point's time, where the server kept them.
  min?: number | null
  avg?: number | null
  max?: number | null
  // The time a count stands for.
  from?: number
  to?: number
}

const MINUTE = 60
const HOUR = 3600
const DAY = 86_400
const STEPS = [5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 2 * HOUR, 3 * HOUR, 4 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 5 * DAY, 7 * DAY, 14 * DAY]

const midnight = (t: number) => {
  const d = new Date(t * 1000)
  d.setHours(0, 0, 0, 0)
  return d
}

// At most `most` round moments between two times, counted from the viewer's midnight: 15:00, 18:00, …, or whole days.
export const timeTicks = (from: number, to: number, most: number): { at: number; day: boolean }[] => {
  if (!(to > from) || most < 1) return []
  const step = STEPS.find(s => (to - from) / s <= most) ?? STEPS[STEPS.length - 1]
  const out: { at: number; day: boolean }[] = []
  const day = midnight(from)
  if (step >= DAY) {
    // By the calendar: a day in which the clocks change isn't 24 hours long.
    for (let i = 0; i < 400; i++) {
      const at = day.getTime() / 1000
      if (at > to) break
      if (at >= from) out.push({ at, day: true })
      day.setDate(day.getDate() + step / DAY)
    }
    return out
  }
  for (let start = day.getTime() / 1000; start <= to; start = day.getTime() / 1000) {
    day.setDate(day.getDate() + 1)
    const next = day.getTime() / 1000
    for (let at = start; at < next && at <= to; at += step) if (at >= from) out.push({ at, day: at === start })
  }
  return out
}

export interface Gap {
  from: number
  to: number
}

export interface Coverage {
  // The first reading, where the series begins later than the window: it wasn't recorded before.
  since: number | null
  // Silences between two readings, and the one after the last.
  gaps: Gap[]
}

// What a window has no readings for, by the same rule the line is broken with.
export const coverageOf = (points: Sample[], [from, to]: [number, number]): Coverage => {
  const runs = sparkRuns(points.map(p => ({ at: p.t, value: p.v })))
  if (!runs.length) return { since: null, gaps: [] }
  const steps = points.slice(1).map((p, i) => p.t - points[i].t).sort((a, b) => a - b)
  const late = (steps.length ? steps[Math.floor((steps.length - 1) / 2)] : 300) * 2.5
  const gaps = runs.slice(1).map((run, i) => ({ from: runs[i][runs[i].length - 1].at, to: run[0].at }))
  const last = runs[runs.length - 1]
  // A bar covers its time to the end, though it is drawn around the middle.
  const end = points[points.length - 1].to ?? last[last.length - 1].at
  if (to - end > late) gaps.push({ from: end, to })
  return { since: runs[0][0].at - from > late ? runs[0][0].at : null, gaps }
}

export interface Summary {
  last: Sample
  lowest: Sample
  highest: Sample
  average: number
  count: number
}

export const summaryOf = (points: Sample[]): Summary | null =>
  points.length ?
    {
      last: points[points.length - 1],
      // Of everything measured, not only of the values the line goes through.
      lowest: points.map(p => ({ t: p.t, v: p.min ?? p.v })).reduce((a, b) => (b.v < a.v ? b : a)),
      highest: points.map(p => ({ t: p.t, v: p.max ?? p.v })).reduce((a, b) => (b.v > a.v ? b : a)),
      average: points.reduce((sum, p) => sum + (p.avg ?? p.v), 0) / points.length,
      count: points.length,
    }
  : null

// The reading at a moment: the nearest one, unless the moment lies in a gap.
export const readingAt = (points: Sample[], t: number): Sample | null => {
  if (!points.length) return null
  const near = points.reduce((a, b) => (Math.abs(b.t - t) < Math.abs(a.t - t) ? b : a))
  const step = points.length > 1 ? (points[points.length - 1].t - points[0].t) / (points.length - 1) : 300
  return Math.abs(near.t - t) <= Math.max(step, 300) ? near : null
}
