// The geometry of a Sparkline, without React: samples in, SVG path data out.

export interface SparkPoint {
  // Any unit, as long as every point uses the same one.
  at: number
  // null: asked for, not known. A sample that is simply missing counts as well (see `gapAfter`).
  value: number | null
  // The lowest and highest reading behind this value, where the series is an aggregate.
  min?: number | null
  max?: number | null
}

export interface SparkShape {
  // One path per unbroken run of samples.
  lines: string[]
  // The min-max band of the runs that have one.
  bands: string[]
  // Samples with a gap on both sides: a path of one point would be invisible.
  dots: { x: number; y: number }[]
  // The newest sample.
  last: { x: number; y: number } | null
}

type Known = { at: number; value: number; min: number; max: number }

const finite = (n: number | null | undefined): n is number => typeof n === 'number' && Number.isFinite(n)

const median = (sorted: number[]) => sorted[Math.floor((sorted.length - 1) / 2)]

// Runs of known samples in time order. A null value ends a run, and so does a silence longer than `gapAfter`: by default
// two and a half times the usual distance between samples, so one that is late isn't a gap and one that is missing is.
export const sparkRuns = (points: SparkPoint[], gapAfter?: number): Known[][] => {
  const sorted = points.filter(p => Number.isFinite(p.at)).sort((a, b) => a.at - b.at)
  const steps = sorted.slice(1).map((p, i) => p.at - sorted[i].at).filter(step => step > 0).sort((a, b) => a - b)
  const limit = gapAfter ?? (steps.length ? median(steps) * 2.5 : Infinity)
  const runs: Known[][] = []
  let run: Known[] = []
  const close = () => {
    if (run.length) runs.push(run)
    run = []
  }
  for (const p of sorted) {
    if (!finite(p.value)) {
      close()
      continue
    }
    if (run.length && p.at - run[run.length - 1].at > limit) close()
    run.push({ at: p.at, value: p.value, min: finite(p.min) ? Math.min(p.min, p.value) : p.value, max: finite(p.max) ? Math.max(p.max, p.value) : p.value })
  }
  close()
  return runs
}

// `span`: the window shown, so a series that starts late or ends early leaves its side empty. `domain`: fixed lowest and
// highest value, for series that share a scale. `inset` keeps the stroke inside the box.
export const sparkShape = (
  points: SparkPoint[],
  { width, height, inset = 2, gapAfter, span, domain }: { width: number; height: number; inset?: number; gapAfter?: number; span?: [number, number]; domain?: [number, number] },
): SparkShape => {
  const runs = sparkRuns(points, gapAfter)
  const known = runs.flat()
  if (!known.length) return { lines: [], bands: [], dots: [], last: null }
  const times = points.map(p => p.at).filter(Number.isFinite)
  const [from, to] = span ?? [Math.min(...times), Math.max(...times)]
  const [low, high] = domain ?? [Math.min(...known.map(p => p.min)), Math.max(...known.map(p => p.max))]
  const round = (n: number) => Math.round(n * 100) / 100
  const x = (at: number) => round(to > from ? inset + ((at - from) / (to - from)) * (width - 2 * inset) : width / 2)
  // A flat series runs through the middle.
  const y = (value: number) => round(high > low ? height - inset - ((value - low) / (high - low)) * (height - 2 * inset) : height / 2)
  const path = (corners: [number, number][]) => corners.map(([px, py], i) => `${i ? 'L' : 'M'}${px},${py}`).join('')
  const drawn = runs.filter(run => run.length > 1)
  const newest = known[known.length - 1]
  return {
    lines: drawn.map(run => path(run.map(p => [x(p.at), y(p.value)]))),
    bands: drawn
      .filter(run => run.some(p => p.max > p.min))
      .map(run => `${path([...run.map((p): [number, number] => [x(p.at), y(p.max)]), ...[...run].reverse().map((p): [number, number] => [x(p.at), y(p.min)])])}Z`),
    dots: runs.filter(run => run.length === 1).map(([p]) => ({ x: x(p.at), y: y(p.value) })),
    last: { x: x(newest.at), y: y(newest.value) },
  }
}
