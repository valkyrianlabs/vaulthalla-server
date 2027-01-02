// Why a sync ended, in plain words. Apart from model.ts, as Files says it too and needs nothing else of a run.
import { plainError } from '../../../../lib/plainError.ts'
import { failureOf } from '../../../health/failure.ts'

// The limit of requests per run that a run reached (Request guardrails on the same page), which isn't a price budget.
const overLimit = (said: string) => /^S3 (?:multipart upload )?request budget exceeded for (\w+)$/.exec(said)?.[1]
export const stopText = (said: string) => {
  const kind = overLimit(said)
  return kind ? `It reached this vault’s limit of ${kind} requests in one run. The limits are under Request guardrails.` : plainError(said)
}

// The same where the server also sends the failure as data (`diag.failures`): its sentence, as `said` is for whoever wants the details.
export const whyText = (failure: unknown, said: string | null | undefined): string | null =>
  (said && overLimit(said) ? null : failureOf(failure)?.words) ?? (said ? stopText(said) : null)
