// The top bar's health badge. Pure: see model.test.ts.
import { LATER_COPY as C } from './laterCopy.ts'

export type BadgeTone = 'ok' | 'info' | 'warn' | 'danger' | 'unknown'

const count = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null)

const countText = (errors: number | null, warnings: number | null) => {
  const parts: string[] = []
  if (errors) parts.push(`${errors} error${errors === 1 ? '' : 's'}`)
  if (warnings) parts.push(`${warnings} warning${warnings === 1 ? '' : 's'}`)
  return parts.join(' · ')
}

const statusText = (status: unknown) =>
  status === 'healthy' ? 'Healthy' : status === 'info' ? 'No issues' : status === 'warning' ? 'Warning' : status === 'error' ? 'Error' : C.badgeUnknown

// The top bar badge (§3, §11): what needs a person, from the unattended counts. Findings everyone has acknowledged or
// silenced leave the badge quiet but never green; a status the server could not determine stays unknown. A server
// that sends no unattended counts is read by its true counts.
export const badgeFor = (raw: Record<string, unknown> | undefined, stale: boolean): { tone: BadgeTone; label: string; title: string } => {
  if (stale || !raw) return { tone: 'unknown', label: C.badgeUnknown, title: C.badgeStale }
  const status = raw.overall_status
  const errors = count(raw.error_count)
  const warnings = count(raw.warning_count)
  const openErrors = count(raw.unattended_error_count) ?? errors
  const openWarnings = count(raw.unattended_warning_count) ?? warnings
  if (openErrors || openWarnings) {
    const label = countText(openErrors, openWarnings)
    return { tone: openErrors ? 'danger' : 'warn', label, title: C.badgeTitle(label) }
  }
  if (errors || warnings) return { tone: 'info', label: C.badgeAllSeen, title: C.badgeAllSeenTitle(countText(errors, warnings)) }
  const tone: BadgeTone = status === 'healthy' || status === 'info' ? 'ok' : status === 'warning' ? 'warn' : status === 'error' ? 'danger' : 'unknown'
  const label = statusText(status)
  return { tone, label, title: C.badgeTitle(label) }
}
