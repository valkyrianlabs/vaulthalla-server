import assert from 'node:assert/strict'
import { test } from 'node:test'
import { LIKELY_COPY, likelyOf } from './model.ts'

const cause = (over: object = {}) => ({
  id: 'api_key_changed', words: 'The API key was changed.', confidence: 'likely',
  evidence: [{ id: 'first_failure', label: 'First failure', value: '', at: 1_800_000_000 }, { id: 'failure', label: 'Failed with', value: 's3.access_denied', at: null }],
  look: { id: 'look', label: 'Open the API keys', kind: 'open', href: '/credentials', command: null, payload: null, effect: null, shell: null }, ...over,
})
const of = (likely: unknown) => likelyOf({ likely })

test('a cause has its facts and one place to look', () => {
  const told = of({ causes: [cause(), cause({ id: 'b', confidence: 'possible', look: { kind: 'shell', label: 'Read the log', shell: 'vh diag logs' } })], note: null, missing: [] })
  assert.deepEqual(told?.causes.map(c => c.likely), [true, false])
  assert.deepEqual(told?.causes[0].facts, [{ label: 'First failure', value: null, at: 1_800_000_000 }, { label: 'Failed with', value: 's3.access_denied', at: null }])
  assert.deepEqual(told?.causes[0].look, { label: 'Open the API keys', href: '/credentials', line: null })
  assert.deepEqual(told?.causes[1].look, { label: 'Read the log', href: null, line: 'vh diag logs' })
})

test('too little to go on is said, and an older server says nothing', () => {
  assert.equal(of({ causes: [], note: 'Not enough to go on.', missing: [] })?.note, 'Not enough to go on.')
  for (const none of [undefined, null, {}, 'x', { causes: 'x', note: 3 }, { causes: [{}], note: null }]) assert.equal(of(none), null)
})

test('what the account may not see is told, what this console doesn’t know isn’t', () => {
  assert.deepEqual(of({ causes: [cause()], missing: ['config_changed', 'later'] })?.missing, [LIKELY_COPY.config_changed])
  assert.deepEqual(of({ causes: [cause()], missing: ['buckets', 'events'] })?.missing, [LIKELY_COPY.unread])
})

test('a place to look is a page of this console or a line to copy, never a command', () => {
  for (const look of [{ kind: 'open', href: 'https://evil.example' }, { kind: 'open', href: '//evil.example' }, { kind: 'command', command: 'vault.remove' }, null]) assert.equal(of({ causes: [cause({ look })] })?.causes[0].look, null)
})
