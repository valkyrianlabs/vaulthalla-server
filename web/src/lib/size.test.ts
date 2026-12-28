import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sizeBytes, sizeEntry, sizeText, sizeUnits, type SizeUnit } from './size.ts'

const GiB = 1024 ** 3

// The same table as core/tests/unit/test_size.cpp and Desktop's ByteSizeTests.
test('counts in 1000 with three digits that count', () => {
  for (const [bytes, text] of [
    [0, '0 B'], [1, '1 B'], [999, '999 B'], [1000, '1 kB'], [1024, '1.02 kB'], [1500, '1.5 kB'], [43008, '43 kB'],
    [999_499, '999 kB'], [999_500, '1 MB'], [1_000_000, '1 MB'], [1_048_576, '1.05 MB'], [9_994_000, '9.99 MB'],
    [9_996_000, '10 MB'], [12_345_678, '12.3 MB'], [99_960_000, '100 MB'], [677_000_000_000, '677 GB'],
    [GiB, '1.07 GB'], [10 * GiB, '10.7 GB'], [25 * GiB, '26.8 GB'], [20_000_000_000, '20 GB'], [1024 ** 4, '1.1 TB'],
    [5e15, '5 PB'],
  ] as [number, string][])
    assert.equal(sizeText(bytes), text)
})

test('a size stands in a field in the unit it is whole in, and comes back to the byte', () => {
  for (const [bytes, amount, unit] of [
    [25e9, '25', 'GB'], [1.5e12, '1500', 'GB'], [2e12, '2', 'TB'], [500e6, '500', 'MB'],
    [25 * GiB, '25', 'GiB'], [2 * 1024 ** 4, '2', 'TiB'], [512 * 1024 ** 2, '512', 'MiB'],
  ] as [number, string, SizeUnit][]) {
    assert.deepEqual(sizeEntry(bytes), { amount, unit })
    assert.equal(sizeBytes(sizeEntry(bytes)), bytes)
  }
  assert.deepEqual(sizeEntry(0), { amount: '', unit: 'GB' })
  assert.deepEqual(sizeEntry(null), { amount: '', unit: 'GB' })
  assert.equal(sizeBytes({ amount: '', unit: 'GB' }), null)
  assert.equal(sizeBytes({ amount: '0', unit: 'GB' }), 0)
  assert.equal(sizeBytes({ amount: '1.5', unit: 'TB' }), 1.5e12)
})

test('units of 1024 are only there for a size that has one', () => {
  assert.deepEqual(sizeUnits('GB'), ['MB', 'GB', 'TB'])
  assert.deepEqual(sizeUnits('GiB'), ['MB', 'GB', 'TB', 'GiB'])
})
