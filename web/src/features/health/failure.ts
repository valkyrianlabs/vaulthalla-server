// Why something failed, as the server says it (`diag.failures`). The words are the server's: nothing here knows a code. Pure: see
// failure.test.ts.
import type { WsModels } from '@/util/generated/wsContract'

export type Failure = WsModels['Failure']

// Read loosely, as an older server sends none. What it has no name for is told by its message alone.
export const failureOf = (raw: unknown): Failure | null => {
  const f = raw as Partial<Failure> | null | undefined
  return f && typeof f === 'object' && typeof f.words === 'string' && f.code !== 'unknown' ? (f as Failure) : null
}

// "While uploading. Cause: Permission. Can be retried."
export const aboutText = (f: Failure): string =>
  [f.stage && f.stage !== 'unknown' ? `While ${f.stage_words}` : null, `Cause: ${f.cause_words}`, f.retryable ? 'Can be retried' : null].filter(Boolean).join('. ') + '.'

// "s3.access_denied, HTTP 403, AccessDenied, request 4TX9"
export const codeText = (f: Failure): string =>
  [f.code, f.upstream?.http_status ? `HTTP ${f.upstream.http_status}` : null, f.upstream?.provider_code, f.upstream?.request_id ? `request ${f.upstream.request_id}` : null].filter(Boolean).join(', ')

// "upload", 3 -> "3 × upload"
export const kindText = (k: WsModels['FailedOperations']): string => `${k.count} × ${k.operation}`
