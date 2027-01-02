// Why a vault's sync status (stats.vault.sync) is what it is: the status is the server's, and these are the facts it is made of,
// in words. Pure: see status.test.ts.
import { formatInt } from '../../../lib/format.ts'
import type { SyncHealthStats } from '../overview/types.ts'
import { whyText } from './runs/stopText.ts'

const some = (n: number | null | undefined): n is number => typeof n === 'number' && n > 0
const count = (n: number, one: string, many = `${one}s`) => `${formatInt(n)} ${n === 1 ? one : many}`

export const NO_LIMIT = 'No limit is set under Request guardrails, so a run may send any number of requests.'

export const statusReasons = (s: SyncHealthStats & { latest_event?: { status?: string | null; failure?: unknown } | null }): string[] => {
  const over = s.latest_event?.status === 'success'
  switch (s.overall_status) {
    case 'stalled':
      return [
        over ?
          some(s.stalled_run_count) ? `The last run succeeded. ${count(s.stalled_run_count, 'earlier run')} that stopped ${s.stalled_run_count === 1 ? 'is' : 'are'} still on record.`
          : 'The last run succeeded. An earlier one never said that it ended.'
        : s.last_stall_reason ? whyText(s.latest_event?.failure, s.last_stall_reason)!
        : 'A run gives no sign of life.',
      ]
    case 'error':
      return [
        over ? 'The last run succeeded.' : null,
        s.last_error_message || s.last_error_code ? `${over ? 'Before it: ' : ''}${whyText(s.latest_event?.failure, s.last_error_message || s.last_error_code)}` : null,
        some(s.failed_ops_24h) ? `${count(s.failed_ops_24h, 'operation')} failed in 24 hours.` : null,
      ].filter((r): r is string => r !== null)
    case 'warning':
      return [
        some(s.conflict_count_open) ? `${count(s.conflict_count_open, 'conflict')} to decide about.` : null,
        some(s.error_count_24h) ? `${count(s.error_count_24h, 'run')} failed in 24 hours, the last one succeeded.` : some(s.error_count_7d) ? `${count(s.error_count_7d, 'run')} failed in 7 days, the last one succeeded.` : some(s.failed_ops_24h) ? `${count(s.failed_ops_24h, 'operation')} failed in 24 hours, the last run succeeded.` : null,
        s.remote_index_stale ? 'What is known of the bucket is older than it may be.' : null,
        s.s3_budget_unlimited_legacy ? NO_LIMIT : null,
      ].filter((r): r is string => r !== null)
    default:
      return []
  }
}
