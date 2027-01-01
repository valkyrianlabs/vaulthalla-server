// Where a chart's scale ends: the labels stand at its bottom, its middle and its top. Pure: see axis.test.ts.

const niceMaxRaw = (max: number) => {
  if (max <= 0) return 1
  const mag = 10 ** Math.floor(Math.log10(max))
  const steps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
  return (steps.find(s => s * mag >= max * 1.05) ?? 10) * mag
}

// What has no halves: its labels are whole as well (0, 1, 2 at least), the one in the middle too. Otherwise "0 B, 1 B, 1 B".
const WHOLE = ['count', 'bytes', 'bytes/s']

export const niceMax = (max: number, unit: string) => {
  if (unit === 'ratio') return max <= 0 ? 1 : max > 1 ? niceMaxRaw(max) : Math.min(1, Math.max(max * 1.15, 0.0001))
  if (WHOLE.includes(unit)) return Math.max(2, 2 * Math.ceil(niceMaxRaw(max) / 2))
  return niceMaxRaw(max)
}
