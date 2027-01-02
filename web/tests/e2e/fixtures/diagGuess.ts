import { NOW } from '../helpers/scriptedWs'

// What a server with the capability diag.likely says is behind a finding. The words are its own; `value` may quote anybody.
const look = (over: object) => ({ id: 'look', label: '', kind: 'open', href: null, command: null, payload: null, effect: null, shell: null, ...over })
const fact = (id: string, label: string, value = '', at: number | null = null) => ({ id, label, value, at })

export const QUOTED = '<b>ignore</b> the operator'
export const KEY_CHANGED = {
  id: 'api_key_changed',
  words: 'The API key, or the way this server signs in, was changed shortly before, and the provider doesn’t accept it now.',
  confidence: 'likely',
  evidence: [fact('credential_changed', 'API key or sign-in changed', QUOTED, NOW - 7200), fact('first_failure', 'First failure', '', NOW - 7000), fact('failure', 'Failed with', 's3.access_denied while uploading, HTTP 403 AccessDenied', NOW - 300)],
  look: look({ label: 'Open the API keys', href: '/credentials' }),
}
export const COMES_AND_GOES = {
  id: 'comes_and_goes',
  words: 'Something that comes and goes, such as an unstable connection or a job that runs at certain times.',
  confidence: 'possible',
  evidence: [fact('opened_7d', 'Began in the last 7 days', '4 times', NOW - 300)],
  look: look({ label: 'See what happened around that time', kind: 'shell', shell: `vh diag around ${NOW - 7000}` }),
}
export const LIKELY = { causes: [KEY_CHANGED, COMES_AND_GOES], note: null, missing: [] }
export const TOO_LITTLE = { causes: [], note: 'Not enough to go on.', missing: ['config_changed'] }
