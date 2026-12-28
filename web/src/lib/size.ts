// Sizes in bytes as text, and the units a size is typed in: the console's only place for either. They count in 1000 and say
// kB, MB, GB, TB, PB, as the server and `vh` (core/include/units/Size.hpp) and Desktop do.

const UNITS = ['B', 'kB', 'MB', 'GB', 'TB', 'PB']

export const sizeText = (bytes: number): string => {
  if (bytes < 1000) return `${Math.round(bytes)} B`
  let scaled = bytes
  let unit = 0
  // 999.5 kB would round to 1000 kB: that is 1 MB.
  while (scaled >= (unit ? 999.5 : 1000) && unit < UNITS.length - 1) {
    scaled /= 1000
    unit += 1
  }
  return `${Number(scaled.toFixed(scaled < 9.995 ? 2 : scaled < 99.95 ? 1 : 0))} ${UNITS[unit]}`
}

const FACTORS = { MB: 1e6, GB: 1e9, TB: 1e12, MiB: 1024 ** 2, GiB: 1024 ** 3, TiB: 1024 ** 4 }
export type SizeUnit = keyof typeof FACTORS

export interface SizeEntry {
  amount: string
  unit: SizeUnit
}

const whole = (bytes: number, units: SizeUnit[]) => units.find(unit => bytes >= FACTORS[unit] && Number.isInteger(bytes / FACTORS[unit]))

// How a size stands in a field. A limit from before sizes counted in 1000 is a whole number of GiB, and says so: "10.7 GB"
// would be a little less than it is.
export const sizeEntry = (bytes: number | null | undefined): SizeEntry => {
  if (!bytes) return { amount: '', unit: 'GB' }
  const unit = whole(bytes, ['TB', 'GB', 'MB']) ?? whole(bytes, ['TiB', 'GiB', 'MiB']) ?? (bytes < 1e8 ? 'MB' : 'GB')
  return { amount: String(Number((bytes / FACTORS[unit]).toFixed(3))), unit }
}

// null: nothing entered.
export const sizeBytes = ({ amount, unit }: SizeEntry): number | null => {
  const n = Number(amount)
  return amount.trim() && Number.isFinite(n) ? Math.round(n * FACTORS[unit]) : null
}

// The units to choose from: those of 1000, and the one the size has now if it is another.
export const sizeUnits = (now: SizeUnit): SizeUnit[] => ['MB', 'GB', 'TB', ...(now.endsWith('iB') ? [now] : [])]
