import assert from 'node:assert/strict'
import test from 'node:test'
import { limitText, openText, subjectHref, subjectName, valueText, whyOf, windowText } from './evidence.ts'

const rate = { rule: 'fuse.error_rate', label: 'Failed operations', metric_key: 'alertable_error_rate', value: 0.031, unit: 'ratio', comparison: 'gt', threshold: 0.02, window_seconds: 3600 }

test('a server that sends no evidence leaves nothing to say', () => {
  assert.deepEqual(whyOf({ class: 'x', message: 'y' }), { evidence: [], subjects: [], openedAt: null, openedOften: null, explanation: null, shell: [] })
  assert.deepEqual(whyOf({ evidence: 'no', subjects: [{}], opened_at: null, explanation: {} }).subjects, [])
})

test('the rule in words', () => {
  const [e] = whyOf({ evidence: [rate] }).evidence
  assert.equal(valueText(e.value!, e.unit), '3.1%')
  assert.equal(limitText(e), 'reported above 2%')
  assert.equal(windowText(e.windowSeconds), 'in the last hour')
  assert.equal(limitText({ ...e, unit: 'boolean', comparison: 'eq', threshold: 0 }), null)
  assert.equal(limitText({ ...e, unit: 'count', threshold: 0 }), null)
  assert.equal(windowText(86_400), 'in the last 24 hours')
  assert.equal(windowText(604_800), 'in the last 7 days')
})

test('an explanation comes from the finding, or from its class in the catalog', () => {
  assert.deepEqual(whyOf({}, { explanation: { meaning: 'M', causes: ['a'], try: ['b'] } }).explanation, { meaning: 'M', causes: ['a'], steps: ['b'] })
  assert.equal(whyOf({ explanation: { meaning: 'own' } }, { explanation: { meaning: 'class' } }).explanation?.meaning, 'own')
})

test('a vault in it is a link, anything else a name', () => {
  const [vault, pool] = whyOf({ subjects: [{ kind: 'vault', id: '4' }, { kind: 'pool', id: 'sync', name: 'Sync' }] }).subjects
  assert.deepEqual([subjectHref(vault), subjectName(vault)], ['/vaults/4', 'Vault 4'])
  assert.deepEqual([subjectHref(pool), subjectName(pool)], [null, 'Sync'])
})

test('how long it has been open', () => {
  const now = new Date(2026, 5, 1, 13, 0, 0).getTime()
  assert.match(openText(now / 1000 - 30, now), /less than a minute$/)
  assert.match(openText(now / 1000 - 3 * 3600, now), /^Open since .+, 3/)
})

test('a line for a terminal is a remedy to copy', () => {
  assert.deepEqual(whyOf({ remedies: [{ kind: 'open', label: 'Open' }, { kind: 'shell', label: 'Read the log', shell: 'journalctl -u vaulthalla' }] }).shell, [
    { label: 'Read the log', line: 'journalctl -u vaulthalla' },
  ])
})

test('an operation leads to its record where the server names one', () => {
  const [known, old] = whyOf({ subjects: [{ kind: 'operation', id: 'share_upload', name: 'upload', record_id: '9f/1' }, { kind: 'operation', id: 'operation', name: 'copy' }] }).subjects
  assert.equal(subjectHref(known), '/health/activity#failure-share_upload-9f%2F1')
  assert.equal(subjectHref(old), null)
})
