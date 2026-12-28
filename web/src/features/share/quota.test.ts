import test from 'node:test'
import assert from 'node:assert/strict'
import { shortageFrom, shortageText } from './quota.ts'

const HEADER = 'needs=677000000000; left=412000000000; volume=3000000000000; period=1d; reference=7F3K-92QD; room=1798300000'

test('the header says all of it', () => {
  assert.deepEqual(shortageFrom(HEADER), { needs: 677e9, left: 412e9, volume: 3e12, period: '1d', room: 1798300000, upload: false, reference: '7F3K-92QD' })
  assert.equal(shortageFrom(`${HEADER}; upload=1`)?.upload, true)
  for (const bad of [null, '', 'needs=1', 'needs=x; left=1; volume=2; period=1d', 'needs=1; left=1; volume=2; period=1y', 'needs=1; left=0; volume=0; period=1d'])
    assert.equal(shortageFrom(bad), null)
})

test('a visitor reads what it takes, what there is, and what to tell whom', () => {
  const text = shortageText(shortageFrom(HEADER)!, 'files.example.com', 1798300000_000 - 3 * 86_400_000)
  assert.equal(text.title, 'This download can’t start: the server’s share quota is used up')
  assert.equal(text.numbers, 'It needs 677 GB. files.example.com has 412 GB left of 3 TB per day.')
  assert.match(text.next, /^There should be room from about \w+/)
  assert.match(shortageText(shortageFrom(HEADER)!, 'x', 1798300000_000 - 60_000).next, /today|tomorrow/)
  assert.equal(
    text.admin,
    'Share quota reached on files.example.com. Download of 677 GB refused, 412 GB of 3 TB (1 day) left.\nSetting: sharing.max_share_bandwidth_volume. Reference: 7F3K-92QD',
  )
})

test('one that never fits names no time', () => {
  const text = shortageText(shortageFrom('needs=4000000000000; left=3000000000000; volume=3000000000000; period=1w; reference=A; upload=1')!, 'files.example.com')
  assert.equal(text.title, 'This upload is bigger than the server’s share quota')
  assert.match(text.numbers, /3 TB left of 3 TB per week\.$/)
  assert.match(text.next, /never start/)
})
