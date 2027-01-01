// What the server did about a finding by itself, tried, or offers (capability diag.fixes). The words are the server's; only the time is
// written here, as this browser writes times. Pure: see model.test.ts.
import type { WsModels } from '@/util/generated/wsContract'

export type Fix = WsModels['HealthFix']
type Known = { fixes?: Fix[] } | undefined

// Of a finding that is over: what fixed it in the last day.
export const fixesOf = (finding: Known, cls: string, recently: Fix[] | undefined): Fix[] => (finding ? (finding.fixes ?? []) : (recently ?? []).filter(f => f.finding === cls))

export const fixText = (fix: Fix, when: (at: number) => string): string => {
  const at = fix.at ? ` at ${when(fix.at)}` : ''
  const by = fix.automatic || !fix.by ? '' : ` by ${fix.by}`
  switch (fix.state) {
    case 'fixed':
      return `Fixed${fix.automatic ? ' by itself' : ''}${at}${by}: ${fix.text}.`
    case 'trying':
      return `Trying${fix.at ? ` since ${when(fix.at)}` : ''} to ${fix.text}.`
    case 'not_helped':
      return [`Tried${at}${by} to ${fix.text}.`, fix.note ? `It did not help: ${fix.note}.` : 'It did not help.', fix.after].filter(Boolean).join(' ')
    default:
      return fix.text
  }
}

// "photos, Backup": said only where the block is about more than one.
export const placeOf = (fix: Fix, all: Fix[]): string | null =>
  new Set(all.map(f => `${f.vault_id}/${f.remote_id ?? 0}`)).size > 1 ? [fix.vault_name, fix.remote_name].filter(Boolean).join(', ') : null

export const keyOf = (fix: Fix) => `${fix.rule}-${fix.vault_id}-${fix.remote_id ?? 0}-${fix.at ?? 0}-${fix.state}`
