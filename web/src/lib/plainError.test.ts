import assert from 'node:assert/strict'
import test from 'node:test'
import { plainError } from './plainError.ts'

const XML = '<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>'

test('a provider’s answer is what it says, not its XML, and the log’s marks are left out', () => {
  assert.equal(plainError(`[FSTask:initBins] S3 GET failed for .vaulthalla/root (HTTP 403): ${XML}`), 'S3 GET failed for .vaulthalla/root (HTTP 403): Access Denied')
  assert.equal(plainError('S3 PUT failed (HTTP 503): <Error><Code>SlowDown</Code></Error>'), 'S3 PUT failed (HTTP 503): SlowDown')
  // Cut off before it said anything.
  assert.equal(plainError('S3 GET failed (HTTP 403): <?xml version="1.0"'), 'S3 GET failed (HTTP 403)')
  assert.equal(plainError('[FSTask] [a b] It broke'), 'It broke')
  assert.equal(plainError("bucket_stopped: reels isn't the bucket this vault knew"), "reels isn't the bucket this vault knew")
})

test('anything else stays as it is', () => {
  for (const said of ['The destination already has a file with this name', 'Failed to rename: /a [1].bin to /b.bin', 'x < y', 'heartbeat timeout', 'reels: gone', 'bucket_stopped:x']) assert.equal(plainError(said), said)
})
