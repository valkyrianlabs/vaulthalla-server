import { test } from 'node:test'
import assert from 'node:assert/strict'
import { BUDGET_PRESETS, presetFor, syncFormDefaults, syncPayload } from './syncPolicy.ts'

const GiB = 1024 ** 3

test('a download cap from before sizes counted in 1000 stays on its preset and is saved to the byte', () => {
  for (const [preset, bytes] of [['conservative', GiB], ['balanced', 10 * GiB], ['bulk', 100 * GiB]] as const) {
    const old = { ...BUDGET_PRESETS[preset], downloaded_bytes: bytes }
    assert.equal(presetFor(old), preset)
    assert.deepEqual(syncPayload(syncFormDefaults({ s3_request_budget: old }), false).s3_request_budget, old)
  }
  assert.equal(presetFor({ ...BUDGET_PRESETS.balanced, downloaded_bytes: 11 * GiB }), 'custom')
  assert.equal(presetFor({ ...BUDGET_PRESETS.balanced, downloaded_bytes: null }), 'custom')
  assert.equal(presetFor(BUDGET_PRESETS.unlimited), 'unlimited')
})

test('a new vault gets 10 GB', () => {
  assert.equal(syncPayload(syncFormDefaults(), false).s3_request_budget.downloaded_bytes, 10e9)
})
