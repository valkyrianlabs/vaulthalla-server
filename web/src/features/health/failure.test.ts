import assert from 'node:assert/strict'
import { test } from 'node:test'
import { aboutText, codeText, failureOf, type Failure } from './failure.ts'

const denied: Failure = {
  stage: 'upload', stage_words: 'uploading', code: 's3.access_denied', words: 'The bucket refused access.', cause: 'permission', cause_words: 'Permission',
  retryable: false, upstream: { http_status: 403, provider_code: 'AccessDenied', request_id: '4TX9' }, detail: 'PUT failed', docs: '/admin/failure-codes#the-buckets-answers',
}

test('a failure says its step, its cause and whether a retry can help', () => {
  assert.equal(aboutText(denied), 'While uploading. Cause: Permission.')
  assert.equal(aboutText({ ...denied, stage: 'unknown', cause_words: 'Network', retryable: true }), 'Cause: Network. Can be retried.')
})

test('the code comes with what the provider answered', () => {
  assert.equal(codeText(denied), 's3.access_denied, HTTP 403, AccessDenied, request 4TX9')
  assert.equal(codeText({ ...denied, code: 'net.dns', upstream: null }), 'net.dns')
  assert.equal(codeText({ ...denied, upstream: { http_status: 503, provider_code: null, request_id: null } }), 's3.access_denied, HTTP 503')
})

test('an older record, and what the server has no name for, are left to their message', () => {
  assert.equal(failureOf(undefined), null)
  assert.equal(failureOf(null), null)
  assert.equal(failureOf({ ...denied, code: 'unknown' }), null)
  assert.equal(failureOf(denied), denied)
})
