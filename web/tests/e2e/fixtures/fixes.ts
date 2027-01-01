import { NOW } from '../helpers/scriptedWs'

// What a server with the capability diag.fixes says it did about a finding, or offers. The words are its own.
const fix = (rule: string, over: object) => ({
  rule, title: '', state: 'offered', vault_id: 4, vault_name: 'Photos', remote_id: 9, remote_name: null, finding: 'system.storage.sync_failing', run_id: 812,
  automatic: false, by: null, at: null, text: '', note: null, after: null, said: '', button: null, can_apply: false, ...over,
})

export const TRIED = fix('outage_cleared', {
  state: 'not_helped', automatic: true, at: NOW - 3600, text: 'sync at once, as the provider answered again', after: 'The next sync stopped for another reason: The bucket refused access.',
})
export const FIXED = { ...TRIED, state: 'fixed', text: 'the provider answered again, so the sync ran at once', after: null }
export const REGION = fix('use_region', { text: 'AWS says the bucket is in eu-west-1. Its API key has another region.', button: 'Use region eu-west-1 for this bucket', can_apply: true })
export const TRYING = { ...REGION, state: 'trying', by: 'cooper', at: NOW, text: 'use the region eu-west-1', button: null, can_apply: false }

export const EVENT = {
  kind: 'fix', at: NOW - 5 * 3600, message: 'Vault 4 (‘Photos’): Fixed by itself: the provider answered again, so the sync ran at once.', severity: null, previous_severity: null,
  class: 'system.storage.sync_failing', subject: null, title: 'An outage is over', opened_at: null, evidence: [], subjects: [], version: null, previous_version: null,
  vault_id: 4, vault_name: 'Photos', error: null, run_id: 800, action: 'outage_cleared', actor: null,
}
