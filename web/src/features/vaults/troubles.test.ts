import { test } from 'node:test'
import assert from 'node:assert/strict'
import { syncTroubles } from './troubles.ts'

const subject = (id: string, detail: string | null = null, kind = 'vault') => ({ kind, id, name: 'x', reason: null, detail, at: null })
const finding = (cls: string, severity: string, subjects?: object[]) => ({ class: `system.storage.${cls}`, severity, subjects })

test('a vault the findings name is in trouble, with the reason in plain words', () => {
  const found = syncTroubles([
    finding('sync_stalling', 'warning', [subject('4', 'told as failing already'), subject('5'), subject('5', 'its other bucket')]),
    finding('sync_failing', 'error', [subject('4', '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>')]),
    finding('files_unsent', 'warning', [subject('6')]),
  ])
  assert.deepEqual([...found.keys()].sort(), [4, 5])
  assert.deepEqual(found.get(4), { word: 'Sync failing', tone: 'danger', why: 'S3 GET failed (HTTP 403): Access Denied', finding: 'system.storage.sync_failing' })
  assert.deepEqual([found.get(5)?.word, found.get(5)?.tone], ['Sync stops early', 'warn'])
})

test('what isn’t a vault, or isn’t named, is nobody’s trouble', () => {
  assert.equal(syncTroubles([finding('sync_failing', 'error', [subject('4', null, 'bucket'), subject('b2')]), finding('sync_failing', 'error')]).size, 0)
})
