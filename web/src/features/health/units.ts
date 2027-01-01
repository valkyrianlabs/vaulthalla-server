// Values with their unit, as the figures, the trends and the charts say them.
import { formatBytes, formatCompact, formatDuration, formatInt, formatPercent } from '@/lib/format'

export const formatUnit = (value: number | null | undefined, unit: string | null | undefined): string => {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—'
  switch (unit) {
    case 'ratio':
      return formatPercent(value, { digits: value !== 0 && Math.abs(value) < 0.01 ? 2 : 1 })
    case 'bytes':
      return formatBytes(value)
    case 'bytes/s':
      return `${formatBytes(value)}/s`
    case 'ms':
      return `${value < 10 ? value.toFixed(1) : Math.round(value)} ms`
    case 'seconds':
      return formatDuration(value)
    case 'ops/s':
      return `${value < 10 ? value.toFixed(2) : formatCompact(value)}/s`
    default:
      return Number.isInteger(value) ? formatCompact(value) : value.toFixed(2)
  }
}

// The value under the crosshair, not rounded for reading at a glance.
export const formatExact = (value: number, unit: string): string => {
  if (unit === 'ratio') return formatPercent(value, { digits: 2 })
  if (unit === 'ms') return `${value.toFixed(2)} ms`
  if (unit === 'count' && Number.isInteger(value)) return formatInt(value)
  if (unit === 'ops/s') return `${value.toFixed(2)}/s`
  return formatUnit(value, unit)
}
