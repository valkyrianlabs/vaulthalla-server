// The range behind a line: the lowest and highest value in each point's time. Pure: see band.test.ts.
import { sparkRuns } from '../../../components/ui/sparklineShape.ts'
import type { Sample } from './time.ts'

export interface Ranged {
  t: number
  min: number
  max: number
}

const ranged = (p: Sample): Ranged | null => (p.min != null && p.max != null ? { t: p.t, min: p.min, max: p.max } : null)

// The stretches with a range. None is drawn towards a point whose range the server didn't keep, or across a gap in the line.
export const bandRuns = (points: Sample[]): Ranged[][] => {
  const known = new Map(points.map(p => [p.t, ranged(p)]))
  const out: Ranged[][] = []
  for (const run of sparkRuns(points.map(p => ({ at: p.t, value: p.v })))) {
    let part: Ranged[] = []
    for (const { at } of run) {
      const range = known.get(at)
      if (range) part.push(range)
      else {
        out.push(part)
        part = []
      }
    }
    out.push(part)
  }
  return out.filter(part => part.length > 1)
}

// What must fit into the chart beside the line; undefined without a band.
export const reachOf = (points: Sample[]): [number, number] | undefined => {
  const all = bandRuns(points).flat()
  return all.length ? [all.reduce((low, p) => Math.min(low, p.min), Infinity), all.reduce((high, p) => Math.max(high, p.max), -Infinity)] : undefined
}
