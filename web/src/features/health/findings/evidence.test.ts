import assert from 'node:assert/strict'
import test from 'node:test'
import { limitText, subjectGroups, subjectHref, subjectName, valueText, whyOf, windowText } from './evidence.ts'
import { openText } from './when.ts'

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
  assert.equal(subjectHref(whyOf({ subjects: [{ kind: 'vault', id: '4', reason: 'sync_failed' }] }).subjects[0]), '/vaults/4/sync')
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

test('what a subject says is plain: an operation by its name, a disk with nothing to add not at all', () => {
  const xml = '[FSTask:initBins] S3 GET failed (HTTP 403): <?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>'
  const { subjects } = whyOf({ subjects: [{ kind: 'vault', id: '5', detail: xml }, { kind: 'disk', id: 'vaults', reason: 'low' }, { kind: 'operation', id: 'operation', name: 'rename' }, { kind: 'operation', id: 'share_upload', detail: '1, the oldest for 20 min' }] })
  assert.deepEqual(subjects.map(s => [subjectName(s), s.detail]), [['Vault 5', 'S3 GET failed (HTTP 403): Access Denied'], ['Rename', null], ['Share upload', '1, the oldest for 20 min']])
  // The words the vault's own page has for it.
  assert.match(whyOf({ subjects: [{ kind: 'vault', id: '7', detail: 'S3 request budget exceeded for PUT' }] }).subjects[0].detail!, /^It reached this vault’s limit of PUT requests/)
})

test('vaults of which the same is said stand together; operations never do', () => {
  const say = (kind: string, id: string, detail: string | null) => ({ kind, id, detail })
  const { subjects } = whyOf({ subjects: [say('vault', '4', 'No key'), say('vault', '5', 'Late'), say('vault', '6', 'No key'), say('operation', 'a', 'x'), say('operation', 'b', 'x'), say('vault', '7', null), say('vault', '8', null)] })
  assert.deepEqual(subjectGroups(subjects).map(g => g.map(s => s.id)), [['4', '6'], ['5'], ['a'], ['b'], ['7'], ['8']])
})

test('a limit that counts itself says so', () => {
  const [e] = whyOf({ evidence: [{ ...rate, unit: 'count', comparison: 'gte', value: 3, threshold: 3 }] }).evidence
  assert.equal(limitText(e), 'reported from 3 on')
})
