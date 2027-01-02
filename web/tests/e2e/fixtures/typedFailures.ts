import { NOW } from '../helpers/scriptedWs'

// What a server with the capability diag.failures says of a failure. The words are its own.
const failure = (code: string, over: object) => ({
  stage: 'upload', stage_words: 'uploading', code, words: '', cause: 'unknown', cause_words: 'Unknown', retryable: false, upstream: null, detail: null, docs: '/admin/failure-codes', ...over,
})

export const DENIED = failure('s3.access_denied', {
  words: 'The bucket refused access.', cause: 'permission', cause_words: 'Permission', upstream: { http_status: 403, provider_code: 'AccessDenied', request_id: '4TX9' }, detail: 'Failed to upload to S3 (HTTP 403)',
})
export const LOST = failure('net.lost', { words: 'The connection to the provider was lost.', cause: 'network', cause_words: 'Network', retryable: true })
export const EXISTS = failure('fs.exists', { stage: 'transfer', stage_words: 'moving or copying', words: 'Something with this name is there already.', cause: 'user_action', cause_words: 'Needs a person' })

const run = (id: number, hours: number, over: object) => ({
  id, run_uuid: `run-${id}`, remote_id: 1, status: 'error', trigger: 'schedule', retry_attempt: 0, started_at: NOW - hours * 3600, ended_at: NOW - hours * 3600 + 42, heartbeat_at: NOW - hours * 3600 + 40, duration_seconds: 42,
  num_ops_total: 12, num_failed_ops: 3, num_conflicts: 0, bytes_up: 1.2e9, bytes_down: 0, error_code: null, error_message: '3 operations failed: HTTP 403, AccessDenied', stall_reason: null, bucket: null, failure: null, failed_operations: [], ...over,
})

export const TYPED = 30
export const OLDER = 20
export const RUNS = [
  run(TYPED, 1, { failure: DENIED, failed_operations: [{ operation: 'upload', count: 2, failure: DENIED }, { operation: 'download', count: 1, failure: LOST }] }),
  run(OLDER, 2, { error_message: 'The bucket answered 503 SlowDown' }),
]
